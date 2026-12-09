# Bug Fix Plan for exe2deb

## Critical Issues (Test-Breaking)

### 1. build-core cross-compilation (Issue 1) - VALIDATE_RUN_BINARY_VERSION
**Location:** `crates/exe2deb-cli/src/commands/build_core.rs`
**Problem:** `validate_run_binary_version` tries to execute Linux ELF on build host
**Fix:** Skip execution on non-Linux hosts, handle cross-arch, allow version override

### 2. .NET single-file bundle_major==0 (Issue 2) - NATIVE_SWAP
**Location:** `crates/exe2deb-core/src/engines/native_swap.rs`
**Problem:** `extract_dotnet_apphost_or_bundle` rejects bundle_major==0, making apphost stub branch unreachable
**Fix:** Handle bundle_major==0 case for non-bundled apphost stubs

### 3. validate_reg_syntax .reg parsing (Issue 3) - REGISTRY
**Location:** `crates/exe2deb-run/src/registry.rs`
**Problem:** Fails on hex(N):, hex:, and quoted '=' in value names
**Fix:** Proper .reg syntax parsing for all formats

### 4. ciopfs overwrites mutable state (Issue 4) - CIOPFS OVERLAY
**Location:** `crates/exe2deb-run/src/prefix.rs`
**Problem:** Overwrites registry hives on every cold mount, drops symlinks
**Fix:** Only initialize ciopfs_backing once, track mounted_by_runner for CiopfsOverlay

### 5. Wine prefix for non-Wine engines (Issue 5) - LAUNCHER
**Location:** `crates/exe2deb-run/src/launcher.rs`
**Problem:** Prepares Wine prefix even for NativeElectron/Java/Dotnet/Python/DosBox/VmRemoteApp
**Fix:** Skip prepare_prefix for non-Wine engines

---

## High/Security Issues

### 6. unpack_sevenz unbounded reads (Issue 6)
**Location:** `crates/exe2deb-core/src/unpacker/archive.rs`
**Fix:** Use .take() on readers, write to temp dir first

### 7. MSI CAB per-CAB limits (Issue 7)
**Location:** `crates/exe2deb-core/src/unpacker/msi.rs`
**Fix:** Cumulative total_bytes, don't block fallback on limit errors

### 8. InstallShield shadows MSI (Issue 8)
**Location:** `crates/exe2deb-core/src/analyzer/runtime_detect.rs`
**Fix:** Check MSI magic before InstallShield strings

### 9. Python cookie ambiguity / varint overflow (Issue 9)
**Location:** `crates/exe2deb-core/src/analyzer/runtime_detect.rs`
**Fix:** Validate pylibname, add bounds checking to varint parsing

---

## Medium Issues

### 10. UAC patch raw replacement / standalone marker (Issue 10)
**Location:** `crates/exe2deb-core/src/engines/wine_overlay.rs` & `crates/exe2deb-core/src/engines/wine_overlay.rs`
**Fix:** Restrict replacement to RT_MANIFEST section, hash-based reg marker

### 11. Version normalization divergence (Issue 11)
**Location:** `crates/exe2deb-core/src/analyzer/compat.rs` vs `crates/exe2deb-core/src/deb/normalize.rs`
**Fix:** Use shared normalize_version logic

### 12. Symlink projection O(N×M) cleanup (Issue 12)
**Location:** `crates/exe2deb-run/src/casefold.rs`
**Fix:** Single-pass with hash set

### 13. NativePython PYZ/library.zip handling (Issue 13)
**Location:** `crates/exe2deb-core/src/engines/native_swap.rs`
**Fix:** Extract PYZ, add library.zip to PYTHONPATH

---

## Low/Polish Issues

### 14. vm_profile unnecessary dep / QEMU comma escaping (Issue 14)
**Location:** `crates/exe2deb-core/src/engines/vm_profile.rs`
**Fix:** Remove exe2deb-core dep for VM, escape QEMU commas

### 15. Inno unknown constants collapse (Issue 15)
**Location:** `crates/exe2deb-core/src/unpacker/inno.rs`
**Fix:** Map {syswow64}, {cf64}, etc. to subdirs

### 16. Clippy warnings (Issue 16)
**Location:** `crates/exe2deb-run/src/launcher.rs`, `crates/exe2deb-run/src/registry.rs`
**Fix:** Remove needless_borrow, use strip_prefix

---

## Execution Order

1. **Issue 1** - build-core cross-compilation (blocks CI)
2. **Issue 2** - .NET apphost stub (core functionality)
3. **Issue 3** - .reg parsing (affects Wine prefixes)
4. **Issue 4** - ciopfs data loss (data integrity)
5. **Issue 5** - Unnecessary Wine prefixes (performance)
6. **Issue 6** - 7z bomb DoS (security)
7. **Issue 7** - MSI multi-CAB limits
8. **Issue 8** - InstallShield misclassification
9. **Issue 9** - Python/varint bounds
10. **Issue 10** - UAC/standalone marker
11. **Issue 11** - Version normalization
12. **Issue 12** - Symlink projection performance
13. **Issue 13** - Python PYZ support
14. **Issue 14** - VM profile polish
15. **Issue 15** - Inno constants
15. **Issue 16** - Clippy warnings