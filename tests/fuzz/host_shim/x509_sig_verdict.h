// Force-included into the fuzz build of the kernel sources that check
// signatures (x509_verify.cpp, tls.cpp, tls13.cpp): the primitives become the
// functions of x509_sig_verdict_impl.h, whose verdict comes from the input. A
// fuzzer cannot sign, so with the real ones nothing behind a signature check
// would ever run. fuzz_x509 / fuzz_ec and the host tests cover the primitives
// themselves.
#pragma once

#define RsaPkcs1V15Verify FuzzRsaPkcs1V15Verify
#define RsaVerifyPkcs1v15Sha512 FuzzRsaVerifyPkcs1v15Sha512
#define RsaPssSha256Verify FuzzRsaPssSha256Verify
#define RsaPssSha384Verify FuzzRsaPssSha384Verify
#define RsaPssSha512Verify FuzzRsaPssSha512Verify
#define Ed25519Verify FuzzEd25519Verify
#define EcdsaVerify FuzzEcdsaVerify
