#!/usr/bin/env python3
"""DuetOS SPIR-V fuzz seed generator.

Emits small, valid SPIR-V modules in the subset the kernel interpreter
accepts (graphics_vk_spirv_parse.cpp): vector / matrix / array / struct /
pointer types, constants, Private / Output / Function variables, composite
construct + extract, matrix-times-vector, a loop, OpKill, a compute
entry point, and regression seeds for interpreter crashes fuzz-all found. fuzz_spirv then starts past the header, id and type-graph
gates and reaches the interpreter.

USAGE: python3 gen_spirv_seeds.py <out_dir>
"""

import os
import struct
import sys

MAGIC = 0x07230203

OP = {
    "Capability": 17, "MemoryModel": 14, "EntryPoint": 15, "ExecutionMode": 16,
    "Decorate": 71, "MemberDecorate": 72,
    "TypeVoid": 19, "TypeBool": 20, "TypeInt": 21, "TypeFloat": 22,
    "TypeVector": 23, "TypeMatrix": 24, "TypeArray": 28, "TypeStruct": 30,
    "TypePointer": 32, "TypeFunction": 33,
    "Constant": 43, "ConstantComposite": 44,
    "Function": 54, "FunctionEnd": 56, "Variable": 59,
    "Load": 61, "Store": 62, "AccessChain": 65,
    "VectorShuffle": 79, "CompositeConstruct": 80, "CompositeExtract": 81,
    "IAdd": 128, "FAdd": 129, "FMul": 133, "MatrixTimesVector": 145,
    "SLessThan": 177,
    "LoopMerge": 246, "SelectionMerge": 247, "Label": 248, "Branch": 249,
    "BranchConditional": 250, "Kill": 252, "Return": 253,
}

SC_OUTPUT = 3
SC_PRIVATE = 6
SC_FUNCTION = 7
EM_VERTEX = 0
EM_FRAGMENT = 4
EM_GLCOMPUTE = 5
DEC_LOCATION = 30
DEC_OFFSET = 35


def f32(x: float) -> int:
    return struct.unpack("<I", struct.pack("<f", x))[0]


class Module:
    def __init__(self, bound: int = 200):
        self.words = [MAGIC, 0x00010000, 0, bound, 0]

    def emit(self, op: str, *ops: int) -> None:
        self.words.append(((len(ops) + 1) << 16) | OP[op])
        self.words.extend(ops)

    def entry(self, model: int, fn: int, *iface: int) -> None:
        name = [0x6E69616D, 0]  # "main\0"
        self.words.append(((3 + len(name) + len(iface)) << 16) | OP["EntryPoint"])
        self.words.extend([model, fn] + name + list(iface))

    def prologue(self, model: int, fn: int, *iface: int) -> None:
        self.emit("Capability", 1)
        self.emit("MemoryModel", 0, 1)
        self.entry(model, fn, *iface)

    def scalars(self) -> None:
        # 1 void, 2 fn-void, 3 f32, 4 i32, 5 bool
        self.emit("TypeVoid", 1)
        self.emit("TypeFunction", 2, 1)
        self.emit("TypeFloat", 3, 32)
        self.emit("TypeInt", 4, 32, 1)
        self.emit("TypeBool", 5)

    def blob(self) -> bytes:
        return b"".join(struct.pack("<I", w & 0xFFFFFFFF) for w in self.words)


def const_color_frag() -> bytes:
    m = Module()
    m.prologue(EM_FRAGMENT, 90, 20)
    m.emit("ExecutionMode", 90, 7)
    m.emit("Decorate", 20, DEC_LOCATION, 0)
    m.scalars()
    m.emit("TypeVector", 10, 3, 4)
    m.emit("TypePointer", 11, SC_OUTPUT, 10)
    m.emit("Variable", 11, 20, SC_OUTPUT)
    for i, v in enumerate((0.25, 0.5, 0.75, 1.0)):
        m.emit("Constant", 3, 30 + i, f32(v))
    m.emit("ConstantComposite", 10, 34, 30, 31, 32, 33)
    m.emit("Function", 1, 90, 0, 2)
    m.emit("Label", 91)
    m.emit("Store", 20, 34)
    m.emit("Return")
    m.emit("FunctionEnd")
    return m.blob()


def matrix_vertex() -> bytes:
    m = Module()
    m.prologue(EM_VERTEX, 90, 22)
    m.emit("Decorate", 22, DEC_LOCATION, 0)
    m.scalars()
    m.emit("TypeVector", 10, 3, 4)
    m.emit("TypeMatrix", 11, 10, 4)
    m.emit("TypeStruct", 12, 11, 10)
    m.emit("MemberDecorate", 12, 0, DEC_OFFSET, 0)
    m.emit("MemberDecorate", 12, 1, DEC_OFFSET, 64)
    m.emit("TypePointer", 13, SC_PRIVATE, 12)
    m.emit("TypePointer", 14, SC_OUTPUT, 10)
    m.emit("TypePointer", 15, SC_PRIVATE, 11)
    m.emit("TypePointer", 16, SC_PRIVATE, 10)
    m.emit("Variable", 13, 21, SC_PRIVATE)
    m.emit("Variable", 14, 22, SC_OUTPUT)
    m.emit("Constant", 4, 40, 0)
    m.emit("Constant", 4, 41, 1)
    m.emit("Constant", 3, 42, f32(2.0))
    m.emit("Function", 1, 90, 0, 2)
    m.emit("Label", 91)
    m.emit("AccessChain", 15, 50, 21, 40)
    m.emit("Load", 11, 51, 50)
    m.emit("AccessChain", 16, 52, 21, 41)
    m.emit("Load", 10, 53, 52)
    m.emit("MatrixTimesVector", 10, 54, 51, 53)
    m.emit("CompositeExtract", 3, 55, 54, 2)
    m.emit("FMul", 3, 56, 55, 42)
    m.emit("CompositeConstruct", 10, 57, 56, 56, 55, 42)
    m.emit("Store", 22, 57)
    m.emit("Return")
    m.emit("FunctionEnd")
    return m.blob()


def kill_frag() -> bytes:
    m = Module()
    m.prologue(EM_FRAGMENT, 90)
    m.emit("ExecutionMode", 90, 7)
    m.scalars()
    m.emit("Constant", 4, 40, 1)
    m.emit("Constant", 4, 41, 2)
    m.emit("Function", 1, 90, 0, 2)
    m.emit("Label", 91)
    m.emit("SLessThan", 5, 50, 40, 41)
    m.emit("SelectionMerge", 93, 0)
    m.emit("BranchConditional", 50, 92, 93)
    m.emit("Label", 92)
    m.emit("Kill")
    m.emit("Label", 93)
    m.emit("Return")
    m.emit("FunctionEnd")
    return m.blob()


def array_loop_compute(local: tuple = (2, 1, 1)) -> bytes:
    m = Module()
    m.prologue(EM_GLCOMPUTE, 90)
    m.emit("ExecutionMode", 90, 17, *local)
    m.scalars()
    m.emit("Constant", 4, 40, 0)
    m.emit("Constant", 4, 41, 1)
    m.emit("Constant", 4, 42, 8)
    m.emit("TypeArray", 10, 4, 42)  # int[8]
    m.emit("TypeVector", 11, 4, 2)
    m.emit("TypeStruct", 12, 10, 11, 3)
    m.emit("TypePointer", 13, SC_FUNCTION, 4)
    m.emit("TypePointer", 14, SC_PRIVATE, 12)
    m.emit("Variable", 14, 20, SC_PRIVATE)
    m.emit("Function", 1, 90, 0, 2)
    m.emit("Label", 91)
    m.emit("Variable", 13, 50, SC_FUNCTION)
    m.emit("Store", 50, 40)
    m.emit("Branch", 92)
    m.emit("Label", 92)
    m.emit("LoopMerge", 95, 94, 0)
    m.emit("Branch", 93)
    m.emit("Label", 93)
    m.emit("Load", 4, 51, 50)
    m.emit("SLessThan", 5, 52, 51, 42)
    m.emit("BranchConditional", 52, 96, 95)
    m.emit("Label", 96)
    m.emit("CompositeConstruct", 11, 53, 51, 51)
    m.emit("CompositeExtract", 4, 54, 53, 1)
    m.emit("Branch", 94)
    m.emit("Label", 94)
    m.emit("IAdd", 4, 55, 54, 41)
    m.emit("Store", 50, 55)
    m.emit("Branch", 92)
    m.emit("Label", 95)
    m.emit("Return")
    m.emit("FunctionEnd")
    return m.blob()


def nested_types() -> bytes:
    m = Module()
    m.prologue(EM_FRAGMENT, 90)
    m.emit("ExecutionMode", 90, 7)
    m.scalars()
    m.emit("Constant", 4, 40, 3)
    m.emit("TypeVector", 10, 3, 3)
    m.emit("TypeArray", 11, 10, 40)
    m.emit("TypeStruct", 12, 3, 11)
    m.emit("TypeStruct", 13, 12, 12, 10)
    m.emit("TypeArray", 14, 13, 40)
    m.emit("TypePointer", 15, SC_PRIVATE, 14)
    m.emit("Variable", 15, 20, SC_PRIVATE)
    m.emit("Function", 1, 90, 0, 2)
    m.emit("Label", 91)
    m.emit("Return")
    m.emit("FunctionEnd")
    return m.blob()


def shuffle_oob_frag() -> bytes:
    # Regression seed (fuzz-all crash, 2026-12): OpVectorShuffle with
    # component literals past the two vec2 sources' combined width. The
    # interpreter indexed its u32[16] operand buffer with `idx - n1`
    # unchecked; 18 is the first word past it, 0x3E000036 the fuzzer's
    # far-out-of-range value. Both must now read as 0.
    m = Module()
    m.prologue(EM_FRAGMENT, 90, 20)
    m.emit("ExecutionMode", 90, 7)
    m.emit("Decorate", 20, DEC_LOCATION, 0)
    m.scalars()
    m.emit("TypeVector", 10, 3, 2)
    m.emit("TypeVector", 11, 3, 4)
    m.emit("TypePointer", 12, SC_OUTPUT, 11)
    m.emit("Variable", 12, 20, SC_OUTPUT)
    for i in range(4):
        m.emit("Constant", 3, 30 + i, f32(1.0 + i))
    m.emit("ConstantComposite", 10, 34, 30, 31)
    m.emit("ConstantComposite", 10, 35, 32, 33)
    m.emit("Function", 1, 90, 0, 2)
    m.emit("Label", 91)
    m.emit("VectorShuffle", 11, 40, 34, 35, 1, 18, 0x3E000036, 0xFFFFFFFF)
    m.emit("Store", 20, 40)
    m.emit("Return")
    m.emit("FunctionEnd")
    return m.blob()


SEEDS = {
    "const_color_frag.spv": const_color_frag,
    "matrix_vertex.spv": matrix_vertex,
    "kill_frag.spv": kill_frag,
    "array_loop_compute.spv": array_loop_compute,
    # 64-invocation workgroup: the fuzz-throughput regression seed.
    "array_loop_compute_8x8x1.spv": lambda: array_loop_compute((8, 8, 1)),
    "nested_types.spv": nested_types,
    "shuffle_oob_frag.spv": shuffle_oob_frag,
}


def main() -> int:
    if len(sys.argv) != 2:
        print(__doc__.strip().splitlines()[-1], file=sys.stderr)
        return 2
    out_dir = sys.argv[1]
    os.makedirs(out_dir, exist_ok=True)
    for name, build in SEEDS.items():
        with open(os.path.join(out_dir, name), "wb") as f:
            f.write(build())
    return 0


if __name__ == "__main__":
    sys.exit(main())
