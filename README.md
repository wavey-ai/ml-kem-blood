# ml-kem-blood

> [!WARNING]
> **EARLY PRE-ALPHA AND UNAUDITED — DO NOT USE IN PRODUCTION.**
> This library has not undergone an independent cryptographic or side-channel audit, and its APIs may change. Best-effort in-place wiping uses `std.mem.volatile_zero` / `std.mem.volatile_zero_slice` / `std.crypto.Wipe`, which cannot guarantee erasure of CPU registers or LLVM backend spill slots (and runtime traps bypass `defer`). Do not deploy for sensitive keys without an independent security review.

Complete pure Blood implementation of **NIST FIPS 203 ML-KEM** (**ML-KEM-512**, **ML-KEM-768**, and **ML-KEM-1024**), built strictly on **stock upstream `blood 0.0.19`** (`std.crypto` + `std.sys.Random`).

- **100% safe Blood**: zero `std.Unsafe`, zero FFI, zero third-party dependencies.
- **Minimal capability surface**: `caps: [.Random]` only (no `.Fs`, `.Net`, `.Process`, or `.Env`).
- **Zero heap allocations** on all deterministic (`*_from_seed_into`), validation (`*_validate_*`, `*_ek_from_dk_into`), and decapsulation (`*_decaps`, `*_decaps_into`) slice paths across all three parameter sets, asserted in tests with `std.perf.heap_allocs()`. *(Randomized `*_keygen_into` / `*_encaps_into` currently allocate once via `std.sys.Random.bytes`; tracked upstream in [`anomalyco/blood#2429`](https://github.com/anomalyco/blood/issues/2429) for zero-alloc `Random.bytes_into`.)*
- **Two ergonomic API layers**:
  - **Zero-allocation raw-slice APIs** (`mlkem512_*`, `mlkem768_*`, `mlkem1024_*`) for packet engines and hot paths.
  - **Typed keys & linear `std.crypto.Secret<T>` APIs** (`EncapsKey{512,768,1024}`, `DecapsKey{512,768,1024}`): affine non-`Copy` decapsulation keys implementing `std.crypto.Wipe` and `std.crypto.SecretStruct`, redacted `Show` (`"<REDACTED>"`), initialized directly inside the `Secret` slot via `Secret.init_with` with compiler-enforced wiping.
- **FIPS 203 compliant & constant-time hardened**:
  - Final `K-PKE.KeyGen` domain separation (`d || k`, `k ∈ {2, 3, 4}`).
  - Strict FIPS 203 §7.2 encapsulation key validation: length and branchless `< 3329` modulus check on every 12-bit coefficient (checked *before* drawing CSPRNG entropy in `*_encaps_into`).
  - Strict FIPS 203 §7.3 decapsulation key validation: length, `std.crypto.ct_eq_fixed` check of embedded `H(ek)`, and branchless `< 3329` modulus checks on both embedded `ek` and `dk_pke`.
  - Constant-time Barrett `Compress_d` (`d ∈ {1, 4, 5, 10, 11}`) with **zero `udiv`/`sdiv`** hardware division instructions.
  - Constant-time Montgomery Cooley-Tukey NTT / Gentleman-Sande InvNTT.
  - Constant-time `black_box`-guarded message expansion (`frommsg`), 64-bit word-wise ciphertext comparison (`ct_is_zero_u64`), and NEON-vectorized implicit rejection (`K̄ = SHAKE256(z || ct, 32)`) selected via `std.crypto.ct_mask_u64` / `ct_pick_u64`.
  - In-place `sha3_256_into` / `sha3_512_into` hashing and best-effort wiping of all secret seeds, polynomials, intermediate shared secrets, and OS RNG `Vec<u8>` backing capacities (`std.crypto.Wipe.wipe_in_place`); `*_decaps_into` also volatile-zeroes `ss_out` on every error path.

## Parameter Sets

| Parameter Set | Security Category | `ek` (B) | `dk` (B) | `ct` (B) | `ss` (B) |
|---|---:|---:|---:|---:|---:|
| **ML-KEM-512** (`k = 2, η₁ = 3, η₂ = 2, d_u = 10, d_v = 4`) | NIST Level 1 | `800` | `1632` | `768` | `32` |
| **ML-KEM-768** (`k = 3, η₁ = 2, η₂ = 2, d_u = 10, d_v = 4`) | NIST Level 3 | `1184` | `2400` | `1088` | `32` |
| **ML-KEM-1024** (`k = 4, η₁ = 2, η₂ = 2, d_u = 11, d_v = 5`) | NIST Level 5 | `1568` | `3168` | `1568` | `32` |

## Installation

Add `ml_kem` from Git using `blood pkg`:

```sh
blood pkg add github:wavey-ai/ml-kem-blood@v0.2.0 --name ml_kem --caps Random
blood pkg lock
```

Or declare it in `package.blood`:

```blood
Package {
    name: "my_app"
    caps: [.Random]
    deps: [
        Dep {
            name: "ml_kem"
            source: .Git { url: "https://github.com/wavey-ai/ml-kem-blood.git", tag: "v0.2.0" }
            caps: [.Random]
        }
    ]
}
```

Tested on stock upstream **`blood 0.0.19`**:

```sh
blood check
blood test
blood test --engine native
blood lint
```

## Usage

### Typed Keys & Linear `std.crypto.Secret<T>` (Recommended)

The Blood compiler refuses to drop or copy `Secret<DecapsKey768>` or `Secret<[u8; 32]>` without explicit wiping (`defer std.crypto.Secret.wipe(move ...)`):

```blood
let (ek, dk) = ml_kem.DecapsKey768.keygen()?
defer std.crypto.Secret.wipe(move dk)

let ct: [u8; 1088] = [0u8; 1088]
let ss_sender = ek.encaps_secret(mut ct)?
defer std.crypto.Secret.wipe(move ss_sender)

let ss_receiver = dk.with_secret_try(|k: view ml_kem.DecapsKey768| -> std.crypto.Secret<[u8; 32]> {
    ml_kem.DecapsKey768.decaps_secret(k, ct)?
})
defer std.crypto.Secret.wipe(move ss_receiver)

assert std.crypto.ct_eq_fixed(ss_sender.expose_bytes(), ss_receiver.expose_bytes())
```

The identical typed API is provided for `EncapsKey512`/`DecapsKey512` and `EncapsKey1024`/`DecapsKey1024`.

### Zero-Allocation Raw Slice API (`mlkem512_*`, `mlkem768_*`, `mlkem1024_*`)

```blood
let ek: [u8; 1184] = [0u8; 1184]
let dk: [u8; 2400] = [0u8; 2400]
let ct: [u8; 1088] = [0u8; 1088]
let ss_out: [u8; 32] = [0u8; 32]
defer { std.mem.volatile_zero(mut dk); std.mem.volatile_zero(mut ss_out) }

ml_kem.mlkem768_keygen_from_seed_into(d, z, mut ek, mut dk)
let ss_enc: [u8; 32] = ml_kem.mlkem768_encaps_from_seed_into(ek, m, mut ct)?
ml_kem.mlkem768_decaps_into(dk, ct, mut ss_out)?
assert std.crypto.ct_eq_fixed(ss_enc, ss_out)
```

## API (`namespace ml_kem`)

### Errors

- `MlKemError.InvalidEncapsulationKey` — wrong `ek` length or any 12-bit coefficient `>= 3329` (FIPS 203 §7.2).
- `MlKemError.InvalidDecapsulationKey` — wrong `dk` length, embedded `H(ek)` hash mismatch, or any coefficient `>= 3329` in embedded `ek` or `dk_pke` (FIPS 203 §7.3).
- `MlKemError.InvalidCiphertext` — wrong `ct` length.

### Per-Parameter-Set Functions (`N ∈ {512, 768, 1024}`)

| Function | Effects / Failures | Heap Allocs |
|---|---|---:|
| `mlkemN_keygen_from_seed_into(d, z, mut ek_out, mut dk_out)` | pure | `0` |
| `mlkemN_keygen_into(mut ek_out, mut dk_out)` | `needs { std.sys.Random } fails { std.os.Errno }` | OS RNG `Vec` only |
| `mlkemN_encaps_from_seed_into(ek, m, mut ct_out) -> [u8; 32]` | `fails { MlKemError }` | `0` |
| `mlkemN_encaps_into(ek, mut ct_out) -> [u8; 32]` | `needs { std.sys.Random } fails { MlKemError, std.os.Errno }` | OS RNG `Vec` only |
| `mlkemN_decaps_into(dk, ct, mut ss_out)` | `fails { MlKemError }` | `0` |
| `mlkemN_decaps(dk, ct) -> [u8; 32]` | `fails { MlKemError }` | `0` |
| `mlkemN_validate_ek(ek) -> bool` / `mlkemN_validate_dk(dk) -> bool` | pure | `0` |
| `mlkemN_ek_from_dk_into(dk, mut ek_out)` | `fails { MlKemError }` | `0` |
| `EncapsKeyN.{from_bytes, as_bytes, encaps_from_seed_into, encaps_secret}` | typed validated public key | `0` (`encaps_from_seed_into`) |
| `DecapsKeyN.{keygen, from_seed, from_bytes, encaps_key, decaps_into, decaps_secret}` | linear `Secret<DecapsKeyN>` | `Secret` slot |

## Verification & Codegen Audit

All `15/15` unit & KAT tests pass on both BIR VM (`blood test`) and native LLVM (`blood test --engine native`) with `0` `blood lint` findings:

- **Official NIST FIPS 203 ACVP corpus (`180/180` vectors byte-for-byte exact across 512 / 768 / 1024):**
  - All `75/75` `ML-KEM-keyGen-FIPS203` vectors (`25` per parameter set) embedded in [nist_acvp_tests.blood](nist_acvp_tests.blood).
  - All `75/75` `ML-KEM-encapDecap-FIPS203` encapsulation vectors and all `30/30` decapsulation VAL vectors (including modified-ciphertext implicit rejection) verified byte-for-byte, with representative vectors for every parameter set embedded in [nist_acvp_tests.blood](nist_acvp_tests.blood).
- **Go stdlib / C2SP final-FIPS-203 accumulated SHAKE-128 KAT (`10,000` iterations):**
  - Matches Go `crypto/mlkem` `TestAccumulated` byte-for-byte: `1114b1b6699ed191734fa339376afa7e285c9e6acf6ff0177d346696ce564415` at `100` iterations (VM & native) and `8a518cc63da366322a8e7a818c7a0d63483cb3528d34a4cf42f35d5ad73f22fc` at `10,000` consecutive KeyGen + Encaps + Decaps + Implicit Rejection iterations (`--engine native`).
- **C2SP/CCTV invalid modulus corpus (`2,595/2,595` rejected):**
  - Verified rejection of all `775` ML-KEM-512, `780` ML-KEM-768, and `1,040` ML-KEM-1024 CCTV invalid encapsulation keys, plus every invalid 12-bit value `3329..=4095` in even and odd slots in [ml_kem_tests.blood](ml_kem_tests.blood).
- **Exhaustive arithmetic proofs:**
  - `mlkem_to_canonical` verified against exact Euclidean `mod 3329` over all `65,536` `i16` values.
  - Constant-time Barrett `Compress_d` verified against exact rational rounding over all `3,329 × 5 = 16,645` inputs (`d ∈ {1, 4, 5, 10, 11}`).
- **ARM64 release disassembly audit (`--release --opt 3 --lto thin --symbols`):**
  - **`0` `udiv`/`sdiv`** hardware division instructions across all `22` compiled `ml_kem` functions.
  - Verified branchless NEON `and.16b` / `orr.16b` selection in `mlkem_poly_frommsg` and `mlkem*_decaps_into` implicit rejection, word-wise non-short-circuiting ciphertext comparison, and preserved (non-DSE'd) volatile zeroization stores before return.

## Benchmarks

5 trials × 2,000 iterations per operation (median and min–max range across trials, single thread, native LLVM builds).

### ML-KEM-768 — Idle Apple M4 (`arm64`, stock `blood 0.0.19`)

| Operation | Median | Range (5 trials) | Throughput |
|---|---:|---:|---:|
| KeyGen | **11.32 µs** | 11.27–13.53 µs | ~88,300 / s |
| Encaps | **10.60 µs** | 10.56–10.77 µs | ~94,300 / s |
| Decaps | **13.31 µs** | 13.00–13.47 µs | ~75,100 / s |

### ML-KEM-768 — AMD EPYC 7713 Zen 3 (`x86_64`, Linux, vs portable Rust `fips203 0.4.3`)

Measured on the same host (Linode `g6-dedicated-8`); Rust `fips203 0.4.3` compiled with `--release` and `RUSTFLAGS="-C target-cpu=native"`. Both implementations are portable safe code compiled through LLVM without hand-written AVX2 assembly (unlike assembly-accelerated libraries such as `libcrux` or `pqclean`).

| Operation | `ml-kem-blood` (median, range) | Rust `fips203 0.4.3` (median, range) | Speedup |
|---|---:|---:|---:|
| KeyGen | **22.92 µs** (21.90–24.99) | 54.01 µs (53.97–54.16) | **2.36×** |
| Encaps | **26.53 µs** (25.89–27.73) | 57.11 µs (56.98–57.22) | **2.15×** |
| Decaps | **32.40 µs** (31.88–36.88) | 75.44 µs (75.39–75.53) | **2.33×** |

## License

MIT — Copyright (c) 2026 Wavey AI. See [LICENSE](LICENSE).
