#pragma once

#include "util/result.h"
#include "web/js/interp.h"
#include "web/js/value.h"

/*
 * DuetOS - kernel/web/js: Map, Set, WeakMap and WeakSet (ECMA-262 24.1 to 24.4).
 *
 * WHAT
 *   One insertion-ordered hash table in the JS arena behind all four: an
 *   entry array (keys, and values for the maps) plus an open-addressed index
 *   of entry numbers. Keys compare with SameValueZero. The object is a host
 *   object tagged JsHostKind::Collection; every native reads its receiver
 *   only through that tag and the collection kind stored with the table, so
 *   `Map.prototype.get.call(x)` on anything else is a TypeError.
 *
 * BOUNDS (a page script is hostile input)
 *   - memory: the arena; clear() and a full table with a quarter of its entries
 *     deleted reuse the storage in place, so a page can do either on every
 *     timer tick. Growth doubles it (the old arrays are not freed: no
 *     collector);
 *   - time: every probe and every entry stepped over is charged to
 *     Interp::stepBudget (ChargeBulk), string keys by their bytes, a rebuild
 *     by its entries. Colliding keys therefore cost the page its own budget;
 *   - at most kMaxCollectionEntries slots, so index arithmetic stays in u32.
 *
 * ITERATION
 *   An iterator, and forEach, survive any change made while they run: every
 *   entry carries its insertion number, and one whose place moved looks for the
 *   first number after the last it visited. Entries added during iteration are
 *   visited, deleted ones not.
 *
 * GAP: WeakMap / WeakSet hold their keys strongly, entries live as long as
 *      the page - revisit with a collector.
 * GAP: `new Map(iterable)` adds entries directly, a patched
 *      Map.prototype.set is not called - revisit if a page depends on it.
 *
 * Context: kernel, single-threaded per Interp.
 */

namespace duetos::web::js
{

using duetos::core::Result;

// Private native ids (below kNativeCallback, covered by the SEC-101 guards).
inline constexpr u16 kExtCollFirst = 0x8100u;
inline constexpr u16 kExtMapCtor = 0x8100u;
inline constexpr u16 kExtSetCtor = 0x8101u;
inline constexpr u16 kExtWeakMapCtor = 0x8102u;
inline constexpr u16 kExtWeakSetCtor = 0x8103u;
inline constexpr u16 kExtCollGet = 0x8104u;
inline constexpr u16 kExtCollSet = 0x8105u;
inline constexpr u16 kExtCollAdd = 0x8106u;
inline constexpr u16 kExtCollHas = 0x8107u;
inline constexpr u16 kExtCollDelete = 0x8108u;
inline constexpr u16 kExtCollClear = 0x8109u;
inline constexpr u16 kExtCollSize = 0x810Au;
inline constexpr u16 kExtCollForEach = 0x810Bu;
inline constexpr u16 kExtCollKeys = 0x810Cu;
inline constexpr u16 kExtCollValues = 0x810Du;
inline constexpr u16 kExtCollEntries = 0x810Eu;
inline constexpr u16 kExtCollLast = 0x810Eu;

inline constexpr u32 kMaxCollectionEntries = 1u << 22;

// Order of Interp::collectionCtors / collectionProtos and of the constructor ids.
enum class CollKind : u8
{
    Map = 0,
    Set = 1,
    WeakMap = 2,
    WeakSet = 3,
};

// Defines the four constructors. Their prototypes are built on first use.
Result<void> InstallCollections(Interp& I);
// The constructor `nativeId` is one of the four (its kind is nativeId - kExtMapCtor).
bool IsCollectionCtor(u16 nativeId);
// `Map.prototype` and friends; nullptr when the arena is full.
JsObject* CollectionPrototype(Interp& I, CollKind kind);
Result<JsValue> CallCollectionNative(Interp& I, u16 id, const JsValue& recv, const JsValue* args, u32 argc);

} // namespace duetos::web::js
