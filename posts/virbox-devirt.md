# Devirtualizing Virbox x64

**Before/After Binaries:** [github.com/swapgs64/swapgs64.github.io/tree/main/virbox](https://github.com/swapgs64/swapgs64.github.io/tree/main/virbox)

**Scope of Recovery:** All `14` of `14` protected functions inside `loginvirbox.exe` (`sub_140001050` through `sub_140001a80`, totaling `2,375` emitted bytes and `562` native x86-64 instructions) were unpacked from zero-backed sections, lifted across `99` VM hooks, re-assembled within their original code budgets, and verified natively on Windows inside the standalone reconstructed executable `loginvirbox_devirt.exe` (`13,312` bytes, zero `RWX` sections, all `14` imports restored across `KERNEL32.dll` and `bcrypt.dll`).

---

## 1. Target Binary and Protection Profile

`loginvirbox.exe` is a 64-bit Windows console authentication executable (`Machine = 0x8664`, `Magic = 0x20b`, `Subsystem = 3`, `ImageBase = 0x140000000`) protected by an unregistered build of Virbox Protector, reconstructed cleanly into the standalone native executable `loginvirbox_devirt.exe`.

Static inspection of the on-disk PE headers reveals a dual-layer protection design combining outer section compression, reflective anti-analysis runtime loading, two-tier import redirection, and hybrid native-to-VM basic-block splicing. On disk, the four original sections of the authentication program (`.text` at `0x140001000`, `.rdata` at `0x140003000`, `.pdata` at `0x140004000`, and `.idata` at `0x140005000`) carry zero raw file bytes (`PointerToRawData = 0`, `SizeOfRawData = 0`). The two inner Virbox virtual machine sections (`.text` at `0x140006000` holding `886,104` bytes of mutated VM handlers and `.data` at `0x1400df000` holding `53,864` bytes of virtual bytecode and runtime tables) are likewise zero-sized on disk. Only three outer sections contain raw bytes in the file: the compressed Virbox unpacker container `.text` at `0x1400ed000` (`642,048` raw bytes, Shannon entropy `7.662`), an outer `.data` state section at `0x14018a000`, and a minimal `.reloc` directory at `0x14018b000`.

Compiled originally without C runtime startup boilerplate, the underlying program implements an interactive console credential verifier:
1. Entry thunk `sub_14000100a` jumps to `sub_140001050`, which aligns the stack, invokes the main authentication routine `sub_140001330`, moves the integer return code into `ecx`, and terminates via `ExitProcess` (`sub_140001ba7`).
2. `sub_140001330` prompts `"Username: "` on `STD_OUTPUT_HANDLE`, reads up to `63` bytes byte-by-byte from `STD_INPUT_HANDLE` via `ReadFile`, and rejects blank input with `"Empty username.\n"` and exit code `1`.
3. `sub_140001330` queries `GetConsoleMode`, clears `ENABLE_ECHO_INPUT` (`mode & ~4`) via `SetConsoleMode` when attached to a console, prints `"Password: "`, reads up to `255` bytes, restores the original console mode, echoes `"\n"`, and rejects blank input with `"Empty password.\n"` and exit code `1`.
4. `sub_140001330` compares the entered username against `"admin"` (`0x140003000`), invokes `sub_140001920` (through thunk `sub_14000101e`) to compute `32` bytes of `PBKDF2-HMAC-SHA256` with `120,000` iterations (`0x1d4c0`) and a `16`-byte salt (`0x140003008`), and compares the derived key against the `32`-byte expected digest (`0x140003018`) in constant time via `sub_140001880` (through thunk `sub_140001019`). Matching credentials print `"Access granted.\n"` and return `0`; any mismatch prints `"Invalid username or password.\n"` and returns `1`.

Static analysis in IDA Pro stalls immediately on `loginvirbox.exe` for four structural reasons:
- **Zero-backed inner sections:** Addresses `0x140001000` through `0x1400ec267` are uninitialized on disk until decompressed by the outer loader at `sub_14014cbc8`.
- **Reflective unregistered trial gate:** Before reaching `OEP`, the loader maps an embedded 64-bit PE DLL onto the heap at `0x100002e5000` that checks trial expiration timestamps against `GetSystemTimeAsFileTime` and halts expired or clock-tampered runs via `MessageBoxA` and `ExitProcess(0x58)`.
- **Two-tier import obfuscation:** Even after dumping memory at `OEP = 0x14000100a`, the `14` `.idata` pointers at `0x140005000..0x1400050c8` do not hold Windows DLL addresses; each slot points into a mutated Virbox trampoline inside `.text` at `0x140006000`.
- **Fine-grained VM splicing:** Rather than wrapping whole functions in single VM blocks, Virbox replaces `99` prologues, basic-block headers, `call` sites, conditional branches, and epilogues across `sub_140001050..sub_140001a80` with 5-byte relative jumps (`e9 disp32`) into `VMENTER` stubs, interleaving virtualized stack-machine execution with surviving fragments of native x86-64 instructions.

```mermaid
flowchart TD
    A["Packed loginvirbox.exe on Disk\nEP = sub_14014cbc8 (644,608 B)"] --> B["Outer Unpacker Stub sub_140183d70\nDecompresses 0x1000..0xdf000 + W^X VirtualProtect"]
    B --> C["Anti-Analysis + Reflective Trial DLL (0x100002e5000)\nDirect Syscall sub_14008b068 + Clean ntdll View + Trial Epoch Check"]
    C --> D["Unpacked Hybrid Image at OEP = sub_14000100a\n14 Functions Spliced with 99 e9 Jumps -> .text@0x6000 VM"]
    D --> E["Byte-Granular Stack VM Interpreter (0x1400a88b0)\n116 Handlers at 0x1400e4050 + Bytecode in .data@0xdf000"]
    E --> F["Symbolic Stack Lifting + Hybrid CFG Merging\nFlag Bit Recovery (CF/ZF/SF) + Two-Pass x86-64 Lowering"]
    F --> G["Standalone loginvirbox_devirt.exe (13,312 B)\nsub_140001050..sub_140001a80 Native x86-64 + Clean 14-Entry IAT"]
```

---

## 2. Packer Layout, Unpacking Execution Flow, and Anti-Analysis Mechanics

### 2.1 Disk vs. Unpacked Section Layout

Comparing the raw PE section headers of `loginvirbox.exe` against the memory snapshot captured upon reaching `OEP = 0x14000100a` exposes the exact boundary between the original target sections, the unpacked Virbox VM runtime, and the outer unpacker stub:

| Index | Name | Virtual Address | Virtual Size | Raw Offset | Raw Size | PE Flags | Disk Entropy | Unpacked Entropy | Role in Memory |
|---|---|---|---|---|---|---|---|---|---|
| `0` | `.text` | `0x140001000` | `0x001c37` | `0x000000` | `0x000000` | `0x60000020` (`R-X`) | `0.000` | `3.311` | Original `14` functions (`sub_140001050..sub_140001a80`) spliced with `99` `e9` hooks + `14` IAT thunks |
| `1` | `.rdata` | `0x140003000` | `0x0006de` | `0x000000` | `0x000000` | `0x40000040` (`R--`) | `0.000` | `2.360` | Plaintext prompts, `"admin"`, salt, PBKDF2 hash, `L"SHA256"`, `16` `UNWIND_INFO` records |
| `2` | `.pdata` | `0x140004000` | `0x0001f8` | `0x000000` | `0x000000` | `0x40000040` (`R--`) | `0.000` | `1.652` | `16` `RUNTIME_FUNCTION` entries (`0x140004000..0x1400040bf`) |
| `3` | `.idata` | `0x140005000` | `0x000600` | `0x000000` | `0x000000` | `0x40000040` (`R--`) | `0.000` | `0.500` | `6` `KERNEL32.dll` (`0x5000..0x5028`) and `8` `bcrypt.dll` (`0x5090..0x50c8`) IAT slots |
| `4` | `.text` | `0x140006000` | `0x0d8558` | `0x000000` | `0x000000` | `0x60000020` (`R-X`) | `0.000` | `6.174` | Virbox VM handlers, `VMENTER`/`VMEXIT` stubs, direct syscall stub, IAT wrappers (`886,104` B) |
| `5` | `.data` | `0x1400df000` | `0x00d268` | `0x000000` | `0x000000` | `0xC0000040` (`RW-`) | `0.000` | `3.988` | VM bytecode streams (`0x1400df000..0x1400ec267`) + `116`-entry handler table at `0x1400e4050` |
| `6` | `.text` | `0x1400ed000` | `0x09cac8` | `0x000400` | `0x09cc00` | `0x60000020` (`R-X`) | `7.662` | `7.663` | Compressed payload + outer unpacker entry (`sub_14014cbc8` -> `sub_140183d70`) |
| `7` | `.data` | `0x14018a000` | `0x0003d0` | `0x09d000` | `0x000400` | `0xC0000040` (`RW-`) | `2.624` | `3.244` | Outer loader state globals |
| `8` | `.reloc` | `0x14018b000` | `0x000040` | `0x09d400` | `0x000200` | `0x42000040` (`R--`) | `0.913` | `4.125` | Outer base relocation block |

### 2.2 Loader Execution Trace from `sub_14014cbc8` to `OEP` (`sub_14000100a`)

Execution begins at `sub_14014cbc8` (`e9 a3 71 03 00`, jumping immediately to `sub_140183d70` near the top of the outer `.text` section). Emulating the 64-bit unpacker stub from `sub_14014cbc8` to the first instruction inside `[0x140001000, 0x140002c37)` recorded `798` Windows API and `syscall` invocations before landing cleanly at `OEP = 0x14000100a` (`sub_14000100a`) with `RSP = 0x2f0000`:

1. **Workspace Allocation and W^X Section Decompression (Events `#001..#026`):** The stub calls `VirtualAlloc(0, 0x5ab27, MEM_COMMIT, PAGE_READWRITE)` to allocate a decompression dictionary and output workspace at `0x10000000000`, followed by per-section `0x25dd0`-byte scratch buffers. Rather than leaving sections permanently `RWX`, Virbox strictly brackets every section write between `VirtualProtect` transitions:
   - Each zero-backed destination region (`0x140001000`, `0x140003000`, `0x140004000`, `0x140005000`, `0x140006000`, and `0x1400df000`) is temporarily set to `PAGE_EXECUTE_READWRITE` (`0x40`).
   - Decompressed payload bytes are copied in place and the scratch heap buffer is released with `VirtualFree`.
   - Final hardware permissions are restored immediately: `PAGE_EXECUTE_READ` (`0x20`) on `.text@0x1000` and `.text@0x6000`, `PAGE_READONLY` (`0x02`) on `.rdata@0x3000`, `.pdata@0x4000`, and `.idata@0x5000`, and `PAGE_READWRITE` (`0x04`) on `.data@0xdf000`.
2. **Bootstrap Import Resolution and Bogus Symbol Anti-Hook Probes (Events `#027..#248`):** At events `#027..#032`, the loader resolves its two static decoy imports (`GetModuleHandleA("bcrypt.dll")` -> `GetProcAddress("BCryptDeriveKeyPBKDF2")` and `GetModuleHandleA("KERNEL32.dll")` -> `GetProcAddress("GetStdHandle")`) while toggling page `0x1400ec000` between `0x40` and `0x20`. It then enumerates `PEB->Ldr` (`InMemoryOrderModuleList`) and loads system libraries (`USER32.dll`, `SHELL32.dll`, `ADVAPI32.dll`, `SHLWAPI.dll`, `winmm.dll`, `WS2_32.dll`, `OLEAUT32.dll`). Between genuine resolutions, the loader deliberately calls `GetProcAddress` on `KERNEL32.dll` for symbols that do not exist in `KERNEL32.dll` (`"free"`, `"malloc"`, `"NtSetContextThread"`, `"NtClose"`, `"NtGetContextThread"`, `"NtOpenThread"`, `"NtQuerySystemInformation"`). Poorly written API-monitoring sandboxes that synthesize fake non-zero function pointers for unknown `GetProcAddress` queries fail this check immediately and trigger `ExitProcess(0x0a)`.
3. **Exception Handler Probing and Debugger Queries (Events `#765..#798`):** In its final pre-`OEP` initialization sequence, the runtime registers and removes a vectored exception handler (`AddVectoredExceptionHandler(1, sub_1400865f0)` -> `RemoveVectoredExceptionHandler`), queries `NtQueryInformationProcess(ProcessDebugPort = 7)` and `NtQueryInformationProcess(ProcessDebugFlags = 31)`, invokes `NtSetInformationThread(ThreadHideFromDebugger = 0x11)`, queries `NtQuerySystemInformation(SystemKernelDebuggerInformation = 35)` and `NtGetContextThread`, and schedules a `winmm.dll` multimedia timer via `timeSetEvent` before jumping to `sub_14000100a`.

### 2.3 Reflective Unregistered Trial Module (`0x100002e5000`)

Because `loginvirbox.exe` was packed with an unregistered evaluation build of Virbox Protector, the loader maps an entire secondary 64-bit PE DLL into heap memory at base `0x100002e5000` and registers its unwind directory dynamically from `0x14001177c` via `RtlAddFunctionTable(FunctionTable = 0x10000302000, EntryCount = 0x148, BaseAddress = 0x100002e5000)`.

Before `OEP` is permitted to run, the loader invokes the reflective DLL's trial enforcement function at `0x100002e6000`, passing a pointer to the embedded license timestamp block (`[rax + 4] = start_epoch`, `[rax + 8] = expiration_epoch`):

```asm
0x100002e6000: mov    qword ptr [rsp + 0x10], rdx
0x100002e6005: mov    qword ptr [rsp + 8], rcx
0x100002e600a: push   rdi
0x100002e600b: sub    rsp, 0x4c0
0x100002e6012: mov    rax, qword ptr [rsp + 0x4d8]   ; license timestamp struct
0x100002e601a: mov    qword ptr [rsp + 0x38], rax
0x100002e6030: xor    ecx, ecx
0x100002e6032: call   0x100002e95dc                  ; GetSystemTimeAsFileTime -> Unix epoch (s)
0x100002e6037: mov    dword ptr [rsp + 0x28], eax    ; now_epoch
0x100002e603b: mov    rax, qword ptr [rsp + 0x38]
0x100002e6040: mov    ecx, dword ptr [rsp + 0x28]
0x100002e6044: mov    eax, dword ptr [rax + 8]       ; expiration_epoch
0x100002e6047: sub    eax, ecx                       ; remaining_seconds = expiration - now
0x100002e6049: mov    dword ptr [rsp + 0x2c], eax
0x100002e6051: cdq
0x100002e6052: mov    ecx, 0x15180                   ; 86,400 seconds per day
0x100002e6057: idiv   ecx
0x100002e6059: mov    dword ptr [rsp + 0x2c], eax    ; remaining_days
0x100002e605d: mov    rax, qword ptr [rsp + 0x38]
0x100002e6062: mov    eax, dword ptr [rax + 4]       ; start_epoch (clock rollback bound)
0x100002e6065: cmp    dword ptr [rsp + 0x28], eax
0x100002e6069: jb     0x100002e607d                  ; clock rolled back -> decrypt warning
0x100002e606b: mov    rax, qword ptr [rsp + 0x38]
0x100002e6070: mov    eax, dword ptr [rax + 8]       ; expiration_epoch
0x100002e6073: cmp    dword ptr [rsp + 0x28], eax
0x100002e6077: jb     0x100002e61d8                  ; within trial window -> skip modal error
...
0x100002e60e3: cmp    dword ptr [rsp + 0x20], 0x4e   ; decrypt 78-byte warning body
0x100002e60e8: jge    0x100002e612d
0x100002e60ea: movsxd rax, dword ptr [rsp + 0x20]
0x100002e60ef: lea    rcx, [rip + 0x101ea]           ; encrypted body bytes
0x100002e60f6: movzx  eax, byte ptr [rcx + rax]
0x100002e60fa: mov    dword ptr [rsp + 0x40], eax
0x100002e60fe: mov    eax, dword ptr [rsp + 0x20]
0x100002e6102: cdq
0x100002e6103: and    edx, 0xf
0x100002e6106: add    eax, edx
0x100002e6108: and    eax, 0xf
0x100002e610b: sub    eax, edx                       ; i % 16
0x100002e610d: cdqe
0x100002e610f: lea    rcx, [rip + 0x101ba]           ; 16-byte XOR key
0x100002e6116: movzx  eax, byte ptr [rcx + rax]
0x100002e611e: xor    ecx, eax
0x100002e6127: mov    byte ptr [rsp + rcx + 0x70], al
...
0x100002e61bb: call   0x100002e6230                  ; format "%s%d days left."
0x100002e61d2: call   qword ptr [rip + 0x10048]      ; USER32.dll MessageBoxA
0x100002e61f4: mov    ecx, 0x58
0x100002e61f9: call   0x100002e8080                  ; terminate with ExitProcess(0x58)
```

When `now_epoch` falls outside `[start_epoch, expiration_epoch)` (for example, if an emulator returns `0` from `GetSystemTimeAsFileTime` or the trial date lapses), the loop at `0x100002e60e3` decrypts `"This application is protected with unregistered version..."` (`0x4e` bytes) and a `0x10`-byte caption using a 16-byte periodic XOR key, formats `"%s%d days left."`, displays a `MessageBoxA` dialog, and exits with code `0x58` (`88`). Unpacking cleanly to `OEP` and reconstructing `loginvirbox_devirt.exe` eliminates this reflective heap DLL completely.

### 2.4 Direct Syscall Stub (`sub_14008b068`) and Clean `ntdll.dll` Disk Mapping (`sub_1400143e2`)

To defeat user-mode inline hooks placed on `ntdll.dll` by debuggers or API tracers, the unpacked Virbox runtime in `.text@0x6000` embeds its own direct `syscall` dispatcher at `sub_14008b068`:

```asm
0x14008b068: 49 92                xchg r10, rax
0x14008b06a: 48 8b c1             mov  rax, rcx              ; move rcx -> r10 (Win64 syscall ABI)
0x14008b06d: 41 52                push r10
0x14008b06f: 49 92                xchg r10, rax              ; rax = SSN, r10 = arg1 (original rcx)
0x14008b071: 58                   pop  rax
0x14008b072: f6 04 25 08 03 fe 7f 01  test byte ptr [0x7ffe0308], 1 ; KUSER_SHARED_DATA.SystemCall
0x14008b07a: 57                   push rdi
0x14008b07b: 48 8b 7c 24 09       mov  rdi, qword ptr [rsp + 9]     ; junk stack peek
0x14008b080: 5f                   pop  rdi
0x14008b081: 0f 85 3f 9b 02 00    jne  0x1400b4bc6                  ; int 0x2e fallback if bit 0 set
0x14008b087: 0f 05                syscall
0x14008b089: 56                   push rsi
0x14008b08a: 48 8b 74 24 08       mov  rsi, qword ptr [rsp + 8]
0x14008b08f: 48 8d 76 6e          lea  rsi, [rsi + 0x6e]            ; paired inverse lea noise
0x14008b093: 48 8d 76 92          lea  rsi, [rsi - 0x6e]
0x14008b097: 48 89 74 24 08       mov  qword ptr [rsp + 8], rsi
0x14008b09c: 48 8b 34 24          mov  rsi, qword ptr [rsp]
0x14008b0a0: 48 8d 64 24 08       lea  rsp, [rsp + 8]
0x14008b0a5: c3                   ret
```

`sub_14008b068` mirrors modern Windows `ntdll.dll` stubs while obfuscating register setup: it swaps `rcx` into `r10` via double `xchg r10, rax` + `push r10` + `pop rax`, checks `byte ptr [0x7ffe0308]` (`KUSER_SHARED_DATA + 0x308`), executes `syscall` at `0x14008b087`, and returns after a paired `lea rsi, [rsi + 0x6e]` / `lea rsi, [rsi - 0x6e]` sequence.

Using `sub_14008b068`, Virbox opens `\??\C:\Windows\System32\ntdll.dll` directly from disk via `NtOpenFile` -> `NtCreateSection` -> `NtMapViewOfSection` (mapped at `0x7ff900000000`, `vsize = 0x1f0e30`) and passes that clean read-only base address into `sub_1400143e2` to validate its PE headers and extract unhooked system service numbers:

```asm
0x1400143e2: 48 89 4c 24 08       mov    qword ptr [rsp + 8], rcx   ; clean ntdll view base
0x1400143e7: 48 83 ec 48          sub    rsp, 0x48
0x1400143eb: 48 8b 44 24 50       mov    rax, qword ptr [rsp + 0x50]
0x1400143f0: 48 89 44 24 20       mov    qword ptr [rsp + 0x20], rax
0x140014404: 48 63 40 3c          movsxd rax, dword ptr [rax + 0x3c]; IMAGE_DOS_HEADER.e_lfanew
0x140014408: 48 8b 4c 24 20       mov    rcx, qword ptr [rsp + 0x20]
0x14001440d: 48 03 c8             add    rcx, rax                   ; IMAGE_NT_HEADERS64
0x140014413: 48 89 44 24 28       mov    qword ptr [rsp + 0x28], rax
0x14001441d: 0f b7 40 04          movzx  eax, word ptr [rax + 4]    ; FileHeader.Machine
0x140014421: 3d 64 86 00 00       cmp    eax, 0x8664                ; IMAGE_FILE_MACHINE_AMD64
0x140014426: 74 10                je     0x140014438
0x14001442d: 0f b7 40 04          movzx  eax, word ptr [rax + 4]
0x140014431: 3d 64 aa 00 00       cmp    eax, 0xaa64                ; IMAGE_FILE_MACHINE_ARM64
0x140014436: 75 19                jne    0x140014451
```

### 2.5 Two-Tier Dynamic Import Redirection

In the unpacked `.text` section (`0x140001000`), application code calls `14` standard 6-byte `ff 25 disp32` thunks (`sub_140001b95` through `sub_140001be3`) referencing `.idata` QWORD slots at `0x140005000..0x140005028` and `0x140005090..0x1400050c8`. However, inspecting `.idata` at `OEP` reveals that Virbox did not write raw `KERNEL32.dll` or `bcrypt.dll` export addresses into `.idata`. Instead, every `.idata` slot points to a dedicated obfuscated wrapper routine inside `.text@0x6000` (`sub_14008fd38` through `sub_1400064c8`), which decrypts the real export address on the fly via position-independent arithmetic before jumping to the target DLL.

Tracing each of the `14` `.idata` pointers through `.text@0x6000` until execution landed inside a loaded system DLL (`RIP >= 0x7ff800000000`) recovered the complete import map:

| Thunk Function | `.idata` Slot VA | Thunk Bytes | Virbox Wrapper in `.text@0x6000` | Target DLL | Resolved Export |
|---|---|---|---|---|---|
| `sub_140001b95` | `0x140005028` | `ff 25 8d 34 00 00` | `sub_14001f2c0` | `KERNEL32.dll` | `GetStdHandle` |
| `sub_140001b9b` | `0x140005000` | `ff 25 5f 34 00 00` | `sub_14008fd38` | `KERNEL32.dll` | `ReadFile` |
| `sub_140001ba1` | `0x140005008` | `ff 25 61 34 00 00` | `sub_14005e688` | `KERNEL32.dll` | `WriteFile` |
| `sub_140001ba7` | `0x140005010` | `ff 25 63 34 00 00` | `sub_14006f478` | `KERNEL32.dll` | `ExitProcess` |
| `sub_140001bad` | `0x140005018` | `ff 25 65 34 00 00` | `sub_1400c1a88` | `KERNEL32.dll` | `GetConsoleMode` |
| `sub_140001bb3` | `0x140005020` | `ff 25 67 34 00 00` | `sub_1400a7400` | `KERNEL32.dll` | `SetConsoleMode` |
| `sub_140001bb9` | `0x140005090` | `ff 25 d1 34 00 00` | `sub_14005a088` | `bcrypt.dll` | `BCryptOpenAlgorithmProvider` |
| `sub_140001bbf` | `0x140005098` | `ff 25 d3 34 00 00` | `sub_1400bb5f8` | `bcrypt.dll` | `BCryptCloseAlgorithmProvider` |
| `sub_140001bc5` | `0x1400050a0` | `ff 25 d5 34 00 00` | `sub_14000f578` | `bcrypt.dll` | `BCryptCreateHash` |
| `sub_140001bcb` | `0x1400050a8` | `ff 25 d7 34 00 00` | `sub_140056840` | `bcrypt.dll` | `BCryptHashData` |
| `sub_140001bd1` | `0x1400050b0` | `ff 25 d9 34 00 00` | `sub_14000dbd8` | `bcrypt.dll` | `BCryptFinishHash` |
| `sub_140001bd7` | `0x1400050b8` | `ff 25 db 34 00 00` | `sub_1400bc238` | `bcrypt.dll` | `BCryptDestroyHash` |
| `sub_140001bdd` | `0x1400050c0` | `ff 25 dd 34 00 00` | `sub_14005fdc0` | `bcrypt.dll` | `BCryptGenRandom` |
| `sub_140001be3` | `0x1400050c8` | `ff 25 df 34 00 00` | `sub_1400064c8` | `bcrypt.dll` | `BCryptDeriveKeyPBKDF2` |

Because `sub_140001b95..sub_140001be3` already encode standard `jmp qword ptr [rip + disp32]` instructions targeting `0x140005000..0x1400050c8`, rebuilding a clean `IMAGE_IMPORT_DESCRIPTOR` array at `0x140005100` whose `FirstThunk` arrays sit at `0x140005000` (`KERNEL32.dll`) and `0x140005090` (`bcrypt.dll`) severs the `.text@0x6000` dependency without modifying a single thunk byte.

---

## 3. Runtime Memory Layout and Unified VM Stack Context Frame

### 3.1 Emulated Win64 Process Address Map

To trace unpacking, isolate individual VM handlers, and execute full differential runs of `OEP` before and after devirtualization, the 64-bit execution environment maps the following deterministic virtual address layout:

| Virtual Address Range | Size | Permissions | Backing / Contents |
|---|---|---|---|
| `0x0000000000100000 .. 0x00000000002fffff` | `2` MB | `RW-` | Native thread stack (`RSP = 0x2f0000` at `OEP`; unified with VM stack) |
| `0x000000007ffe0000 .. 0x000000007ffe0fff` | `4` KB | `R--` | `KUSER_SHARED_DATA` (`+0x308 = 0` for `syscall` path in `sub_14008b068`) |
| `0x0000000140000000 .. 0x000000014018bfff` | `1,584` KB | Per-section | `loginvirbox.exe` image (`0x1000..0x5fff` target, `0x6000..0xecfff` VM, `0xed000..` loader) |
| `0x0000010000000000 .. 0x00000100003fffff` | `4` MB | Dynamic | `VirtualAlloc` / `RtlAllocateHeap` arena (`0x10000167000` VM guard block; `0x100002e5000` trial DLL) |
| `0x00007ff700000000 .. 0x00007ff70002ffff` | `192` KB | `RW-` | `GS`-pointed `TEB` (`0x7ff700000000`), `PEB` (`+0x60`), and `PEB_LDR_DATA` linked module lists |
| `0x00007ff800000000 .. 0x00007ff87fffffff` | Mapped DLLs | `R-X` / `R--` | Real host `ntdll.dll`, `KERNEL32.dll`, `KERNELBASE.dll`, `bcrypt.dll`, `USER32.dll`, `winmm.dll` |
| `0x00007ff900000000 .. 0x00007ff9001f0fff` | `1,988` KB | `R--` | Clean disk-backed `NtMapViewOfSection` view of `\??\C:\Windows\System32\ntdll.dll` |

### 3.2 Unified `0xc0`-Byte (`192`-Byte) VM Context Frame

Unlike virtual machines such as VMProtect that maintain a separate register file pointer (`RBP` or `RDI`) distinct from a dedicated virtual stack pointer, Virbox unifies both structures on the hardware stack register `RSP`. Upon entering any virtualized basic block, `VMENTER` constructs a `0xc0`-byte (`24`-QWORD, `192`-byte) context frame directly below the caller's native `RSP`. From that point forward:
- Context registers (`RFLAGS` and all `16` x86-64 GPRs) live at fixed positive byte offsets from the base of the `0xc0`-byte context frame (`+0x38` through `+0xb8`).
- Every virtual push (`PUSH_STK_*`, `PUSH_IMM_*`, `DUP_*`, `ADD_F_*`, etc.) decrements `RSP` by `1`, `2`, `4`, or `8` bytes, growing the evaluation stack downward below `+0x00`.
- Every `PUSH_STK_w u16` or `POP_STK_w u16` accesses `[RSP + u16]`, meaning the compiler adjusts the `u16` displacement dynamically at every bytecode instruction according to the instantaneous virtual stack depth.

Tracing `VMENTER` (`sub_140060d60`) with distinct 64-bit taint markers in every hardware register established the exact `0xc0`-byte frame layout at the start of bytecode evaluation (immediately after the entry `24 x POP_STK_8 0xc0` sequence):

```text
Low Memory (Virtual Operand Stack grows downward via RSP -= 1, 2, 4, 8)
  ^
  |   [RSP - ...]        Active byte-granular VM evaluation stack (temporaries, flags, pointers)
  +--------------------+-------------------------------------------------------------------------+
  |   RSP + 0x00       | 0x41a927a83fa1daef   Frame integrity cookie #3                          |
  |   RSP + 0x08       | 0x3b430bdd1669eb74   Frame integrity cookie #2                          |
  |   RSP + 0x10       | 0x1b9853842002f026   Frame integrity cookie #1                          |
  |   RSP + 0x18       | 0x4938106262c8d1d3   Cookie #0 (reused as scratch / call-target slot)   |
  |   RSP + 0x20       | 0x0000000000000000   Reserved / zero-initialized slot                   |
  |   RSP + 0x28       | 0x0000000000000000   ASLR image slide (runtime_base - 0x140000000)      |
  |   RSP + 0x30       | 0x0000000140000000   Runtime image base                                 |
  |   RSP + 0x38       | RFLAGS               Saved processor flags (pushed via pushfq)          |
  |   RSP + 0x40       | R15                  Saved general-purpose register R15                 |
  |   RSP + 0x48       | R14                  Saved general-purpose register R14                 |
  |   RSP + 0x50       | R13                  Saved general-purpose register R13                 |
  |   RSP + 0x58       | R12                  Saved general-purpose register R12                 |
  |   RSP + 0x60       | R11                  Saved general-purpose register R11                 |
  |   RSP + 0x68       | R10                  Saved general-purpose register R10                 |
  |   RSP + 0x70       | R9                   Saved general-purpose register R9                  |
  |   RSP + 0x78       | R8                   Saved general-purpose register R8                  |
  |   RSP + 0x80       | RDI                  Saved general-purpose register RDI                 |
  |   RSP + 0x88       | RSI                  Saved native RSI (before RSI became VIP)           |
  |   RSP + 0x90       | RBP                  Saved general-purpose register RBP                 |
  |   RSP + 0x98       | RSP_caller           Original caller RSP at hook site (+0xe8 adjusted)  |
  |   RSP + 0xa0       | RBX                  Saved general-purpose register RBX                 |
  |   RSP + 0xa8       | RDX                  Saved general-purpose register RDX                 |
  |   RSP + 0xb0       | RCX                  Saved general-purpose register RCX                 |
  |   RSP + 0xb8       | RAX                  Saved general-purpose register RAX                 |
  +--------------------+-------------------------------------------------------------------------+
  |   RSP + 0xc0       | Consumed VIP slot (RSP_caller - 0x08); RSP_caller starts at RSP + 0xc8  |
  v
High Memory
```

Sub-register reads and writes map directly onto byte offsets inside this frame on little-endian x86-64:
- Reading 32-bit `EAX` uses `PUSH_STK_4 0xb8` (when stack depth is `0`), whereas clearing the upper `32` bits of `RAX` writes `0` to `0xbc`.
- Reading 8-bit `AL` or `CL` addresses `+0xb8` or `+0xb0`; reading bit `6` (`ZF`) of `RFLAGS` loads the 16-bit word at `+0x38` and shifts right by `6`, while reading `CF` masks bit `0` of byte `+0x38`.

---

## 4. Virbox Virtual Machine Architecture (`VMENTER` and `VMEXIT` Internals)

### 4.1 Hardware Register Bindings Inside the Interpreter

Throughout VM execution (`0x1400a88b0` and all `116` handlers), Virbox assigns x86-64 registers as follows:

| Hardware Register | VM Architectural Role | Live Across Dispatch | Notes |
|---|---|---|---|
| `RSI` | `VIP` (Virtual Instruction Pointer) | Yes | Points directly to unencrypted bytecode in `.data` (`0x1400df000..0x1400ec267`), advancing monotonically (`+1`, `+2`, `+3`, `+5`, `+9`, or signed branch delta) |
| `RSP` | `VSP` (Virtual Stack + Context Pointer) | Yes | Byte-aligned stack pointer; unaligned `RSP` values (`RSP % 8` nonzero) occur routinely whenever 1-byte, 2-byte, or 4-byte operands sit on the virtual stack |
| `RAX` | Current opcode index (`0..115`) | Dispatcher only | Zero-extended from `byte ptr [rsi]` at `0x1400a88b0`; available as scratch inside handlers |
| `EBX` | Prefetched 4-byte operand cache | Dispatcher -> Handler | Loaded from `dword ptr [rsi + 1]` at `0x1400a88c1`; handlers either consume `ebx` or re-read `[rsi + 1]` directly |
| `RDX` | Handler table base (`0x1400e4050`) | Dispatcher only | Computed via `lea rdx, [rip]; add rdx, 0xc2ffa` at `0x14002104f`; scratch inside handlers |
| `RCX`, `RDI`, `RBP`, `R8..R15` | Mutated handler scratch registers | Scratch (preserved or unused) | Saved in context frame `[RSP + 0x40..0xb8]`; handlers freely use `RCX`/`RDI`/`RDX`/`RBX`/`RAX` and dummy `RBP` arithmetic |

### 4.2 Bytecode Instruction Encoding Formats

Every instruction in `.data@0xdf000` starts with a 1-byte opcode (`0x00..0x73`, decimal `0..115`) followed by zero to eight little-endian immediate bytes:

| Encoding Class | Total Length | Layout | Used By Opcodes |
|---|---|---|---|
| Implicit stack op | `1` byte | `[op:u8]` | `12..14`, `16..18`, `21..99`, `103`, `105`, `109..114` |
| 8-bit immediate | `2` bytes | `[op:u8][imm8:u8]` | `8` (`PUSH_IMM_1`) |
| 16-bit stack offset / immediate / guard ID | `3` bytes | `[op:u8][u16:le16]` | `0..7` (`PUSH_STK_*`, `POP_STK_*`), `9` (`PUSH_IMM_2`), `106` (`SP_ADJ`), `115` (`VM_GUARD_PREFIX`) |
| 32-bit immediate / relative branch | `5` bytes | `[op:u8][val32:le32]` | `10` (`PUSH_IMM_4`), `102` (`JNZ_REL32`), `107` (`CHECK_107`) |
| 64-bit immediate | `9` bytes | `[op:u8][imm64:le64]` | `11` (`PUSH_IMM_8`) |
| Variable inline displacement | `5 + disp32` bytes | `[0x68][disp32:i32][inline_bytes...]` | `104` (`JMP_REL32` / metadata skip: `VIP = VIP + 5 + disp32`) |

### 4.3 `VMENTER` Disassembly and Frame Allocation (`sub_1400a5aa8` -> `sub_140060d60`)

Every 5-byte `e9` hook in `.text@0x1000` jumps to a dedicated per-hook `VMENTER` stub in `.text@0x6000` that computes that block's entry `VIP` and transfers control into the shared `VMENTER` context builder `sub_140060d60`. Tracing Hook `#1` at `sub_140001050` (`e9 53 4a 0a 00` -> `sub_1400a5aa8`) shows the exact sequence:

```asm
; Hook #1 in .text: entry of sub_140001050 (mainCRTStartup)
0x140001050: e9 53 4a 0a 00             jmp    sub_1400a5aa8

; Per-hook VMENTER stub sub_1400a5aa8: save RCX and RBX via xchg+lea push macros, compute VIP
0x1400a5aa8: e9 cb 63 00 00             jmp    0x1400abe78
0x1400abe78: 48 87 cf                   xchg   rdi, rcx
0x1400abe7b: 48 8d 64 24 f8             lea    rsp, [rsp - 8]        ; push original RCX without "push rcx"
0x1400abe80: 48 89 3c 24                mov    qword ptr [rsp], rdi
0x1400abe84: 48 8b f9                   mov    rdi, rcx
0x1400abe87: 48 8b 0c 24                mov    rcx, qword ptr [rsp]
...                                     ; [mutated call $+0x11 -> 0x1400d1d18 -> 0x1400cc348: pushes RAX, RBX]
0x1400a5aae: 48 b8 9c ab 03 00 00 00 00 00  movabs rax, 0x3ab9c      ; per-hook signed RVA delta
0x1400a5ab8: 48 8d 1d 00 00 00 00       lea    rbx, [rip]            ; rbx = 0x1400a5abf
0x1400a5abf: e9 14 14 fd ff             jmp    0x140076ed8
...                                     ; [indirect jump -> 0x140020d90 -> 0x1400d02d0]
0x1400d02d0: 48 63 c0                   movsxd rax, eax              ; rax = +0x3ab9c
0x1400d02dd: 48 8d 44 03 f5             lea    rax, [rbx + rax - 0xb]; VIP = 0x1400a5abf + 0x3ab9c - 0xb = 0x1400e0650
0x1400d02f6: 48 87 04 24                xchg   qword ptr [rsp], rax  ; store VIP = 0x1400e0650 on stack, restore RAX
0x1400d02fd: e9 3e ff f3 ff             jmp    sub_140010240         ; -> 0x140008de8 -> 0x14001eb10 -> sub_140060d60
```

At `0x1400d02dd`, `VIP` is computed in position-independent form as:
$$\text{VIP} = \text{RIP}_{0x1400a5abf} + \text{sext32}(\text{0x3ab9c}) - \text{0x0b} = \text{0x1400e0650}$$
The stub exchanges `0x1400e0650` onto `[RSP]` while restoring all caller registers, leaving `RSP = RSP_caller - 8` with `[RSP] = 0x1400e0650` (`VIP`), and jumps into `sub_140060d60`:

```asm
; Shared VMENTER context builder sub_140060d60
0x140060d60: 48 8d a4 24 40 ff ff ff    lea    rsp, [rsp - 0xc0]     ; reserve 192-byte gap below VIP slot
0x140060d72: 48 91                      xchg   rcx, rax              ; push RAX (5-insn xchg+lea macro)
0x140060d74: 48 8d 64 24 f8             lea    rsp, [rsp - 8]
0x140060d79: 48 89 0c 24                mov    qword ptr [rsp], rcx
0x140060d7d: 48 8b c8                   mov    rcx, rax
0x140060d80: 48 8b 04 24                mov    rax, qword ptr [rsp]
...                                     ; push RCX, RDX, RBX via identical 5-insn macros
0x140060dbd: 54                         push   rsp                   ; push intermediate RSP
...                                     ; push RBP, RSI, RDI, R8, R9, R10, R11, R12, R13, R14, R15
0x140060ea8: 9c                         pushfq                       ; push hardware RFLAGS (+0x38)
0x140060ec5: 81 44 24 60 e8 00 00 00    add    dword ptr [rsp + 0x60], 0xe8 ; fix saved RSP -> exact RSP_caller
0x140060eeb: 48 bf 00 00 00 40 01 00 00 00  movabs rdi, 0x140000000  ; push preferred ImageBase (+0x30)
...                                     ; push 0 (+0x28 ASLR slide), push 0 (+0x20 scratch)
0x140010278: 48 8d 05 00 00 00 00       lea    rax, [rip]            ; compute runtime ASLR slide:
0x140057a3a: 48 b8 7d 02 01 00 00 00 00 00  movabs rax, 0x1027d      ; slide = rip_14001027f - (ImageBase + 0x1027d) - 2
0x140057aa3: 48 ba d3 d1 c8 62 62 10 38 49  movabs rdx, 0x4938106262c8d1d3 ; push cookie #0 (+0x18)
0x140057ac5: 48 b9 26 f0 02 20 84 53 98 1b  movabs rcx, 0x1b9853842002f026 ; push cookie #1 (+0x10)
0x140057ae7: 48 bb 74 eb 69 16 dd 0b 43 3b  movabs rbx, 0x3b430bdd1669eb74 ; push cookie #2 (+0x08)
0x140057b09: 48 b9 ef da a1 3f a8 27 a9 41  movabs rcx, 0x41a927a83fa1daef ; push cookie #3 (+0x00)
0x140057b2c: 48 8b 8c 24 80 01 00 00    mov    rcx, qword ptr [rsp + 0x180]; load VIP (0xc0 frame + 0xc0 gap = +0x180)
0x140057b35: 48 87 ce                   xchg   rsi, rcx              ; RSI = VIP = 0x1400e0650
0x140057b39: e9 0a 95 fc ff             jmp    sub_140021048         ; -> 0x1400a88b0 central dispatcher
```

This trace explains two foundational architectural details of Virbox that appear opaque when inspecting bytecode in isolation:
1. **Why `add dword ptr [rsp + 0x60], 0xe8` restores exact `RSP_caller`:** At `0x140060dbd` (`push rsp`), `RSP` has already been decremented by `0x08` (`VIP` slot) + `0xc0` (`lea rsp, [rsp - 0xc0]`) + `0x20` (`RAX`, `RCX`, `RDX`, `RBX`) = `0xe8` bytes. After `12` more pushes (`RBP..R15` and `pushfq`, `12 * 8 = 0x60` bytes), that saved `RSP` sits at `[rsp + 0x60]`. Adding `0xe8` reconstructs the exact native `RSP_caller` prior to `VMENTER`.
2. **Why every bytecode entry block begins with `24` consecutive `POP_STK_8 0xc0` (`07 c0 00`) instructions:** Because `sub_140060d60` reserved a `0xc0`-byte gap (`0xc8`-byte gap including the consumed `VIP` slot at `+0x180`, or `0xc0` relative to each pre-increment pop), the `24` QWORDs of the context frame initially sit `0xc0` bytes below `RSP_caller`. Executing `POP_STK_8 0xc0` (`mov rbx, [rsp]; mov [rsp + 0xc0], rbx; add rsp, 8`) `24` times in succession copies all `24` QWORDs (`+0x00..+0xb8`) upward by `0xc0` bytes across the `0xc0`-byte scratch gap (`RSP_caller - 0xc8 .. RSP_caller - 0x10`), leaving the consumed `VIP` slot at `RSP + 0xc0` (`RSP_caller - 0x08`) and `RSP_caller` at `RSP + 0xc8`.

### 4.4 `VMEXIT` Architectures (`op=105`, `op=103`, and `op=114`)

Virbox employs three distinct VM-exit mechanisms depending on whether the virtualized block jumps unconditionally to native code (`op=105` / `op=112`), branches conditionally out of the VM (`op=103`), or invokes a native subroutine and resumes bytecode execution afterward (`op=114`).

#### Unconditional Native Jump / Function Return (`op=105` `sub_1400a61e0` -> `sub_14001da18`)

Before executing `op=105` (`0x69`), bytecode pushes the 8-byte target virtual address onto `[RSP]` (leaving the `0xc0`-byte context frame at `[RSP + 0x08 .. RSP + 0xc0]`). Handler `sub_1400a61e0` routes through `0x1400831e8 -> 0x14005c9f0 -> 0x1400610b0` into the shared 24-instruction restoration core `sub_14001da18`:

```asm
0x14001da18: 48 8b 84 24 c0 00 00 00    mov  rax, qword ptr [rsp + 0xc0] ; restore native RAX
0x14001da20: 48 83 ac 24 a0 00 00 00 08 sub  qword ptr [rsp + 0xa0], 8   ; RSP_caller -= 8 (transient return slot)
0x14001da29: 48 8b 94 24 a0 00 00 00    mov  rdx, qword ptr [rsp + 0xa0] ; rdx = RSP_caller - 8
0x14001da31: 48 8b 1c 24                mov  rbx, qword ptr [rsp]        ; rbx = target native VA
0x14001da35: 48 89 1a                   mov  qword ptr [rdx], rbx        ; [RSP_caller - 8] = target VA
0x14001da38: ff 74 24 40                push qword ptr [rsp + 0x40]      ; push saved RFLAGS
0x14001da3c: 9d                         popfq                            ; restore hardware RFLAGS
0x14001da3d: 4c 8b 7c 24 48             mov  r15, qword ptr [rsp + 0x48]
0x14001da42: 4c 8b 74 24 50             mov  r14, qword ptr [rsp + 0x50]
0x14001da47: 4c 8b 6c 24 58             mov  r13, qword ptr [rsp + 0x58]
0x14001da4c: 4c 8b 64 24 60             mov  r12, qword ptr [rsp + 0x60]
0x14001da51: 4c 8b 5c 24 68             mov  r11, qword ptr [rsp + 0x68]
0x14001da56: 4c 8b 54 24 70             mov  r10, qword ptr [rsp + 0x70]
0x14001da5b: 4c 8b 4c 24 78             mov  r9,  qword ptr [rsp + 0x78]
0x14001da60: 4c 8b 84 24 80 00 00 00    mov  r8,  qword ptr [rsp + 0x80]
0x14001da68: 48 8b bc 24 88 00 00 00    mov  rdi, qword ptr [rsp + 0x88]
0x14001da70: 48 8b b4 24 90 00 00 00    mov  rsi, qword ptr [rsp + 0x90]
0x14001da78: 48 8b ac 24 98 00 00 00    mov  rbp, qword ptr [rsp + 0x98]
0x14001da80: 48 8b 9c 24 a8 00 00 00    mov  rbx, qword ptr [rsp + 0xa8]
0x14001da88: 48 8b 94 24 b0 00 00 00    mov  rdx, qword ptr [rsp + 0xb0]
0x14001da90: 48 8b 8c 24 b8 00 00 00    mov  rcx, qword ptr [rsp + 0xb8]
0x14001da98: 48 8b a4 24 a0 00 00 00    mov  rsp, qword ptr [rsp + 0xa0] ; rsp = RSP_caller - 8
0x14001daa0: 48 8d 64 24 08             lea  rsp, [rsp + 8]              ; rsp = RSP_caller (flags preserved)
0x14001daa5: ff 64 24 f8                jmp  qword ptr [rsp - 8]         ; jump to target VA with zero reg clobber
```

Notice the red-zone trick at `0x14001daa0..0x14001daa5`: `sub_14001da18` parks the destination address at `[RSP_caller - 8]`, restores every single register (`RAX..R15` and `RFLAGS`), increments `RSP` back to `RSP_caller` using `lea rsp, [rsp + 8]` (so `RFLAGS` is untouched), and executes `jmp qword ptr [rsp - 8]`. When `op=105` implements a native `ret` (as in epilogue hooks `#21`, `#27`, `#28`, `#65`, `#70`, `#73`, `#80`, `#83`, `#87`, `#89`, `#91`, `#99`), bytecode first dereferences `[RSP_caller]` via `LOAD_8`, increments `RSP_caller` by `8` (plus frame size) via `SP_ADJ`, and hands the popped return address to `sub_14001da18`.

#### Conditional Native Branch Exit (`op=103` `sub_14000e190`)

Across `38` conditional hooks in `.text`, Virbox evaluates a flag condition on the virtual stack, pushes the taken 8-byte native target VA followed by a 1-byte boolean (`0` or `1`), and executes `op=103` (`sub_14000e190`). If bit `0` of the popped condition byte is `1`, `sub_14000e190` transfers control to `sub_14001da18` to exit the VM to the taken native target VA; if bit `0` is `0`, `sub_14000e190` discards the 8-byte target VA, advances `VIP` by `1`, and continues executing the fall-through bytecode path (which pushes the fall-through native VA and exits via `op=105`).

#### Call-and-Resume Bridge (`op=114` `sub_1400c4778` -> `sub_140015e68`)

Whenever a virtualized block calls a Windows API or another internal function (such as `call sub_140001330` or `call WriteFile`), Virbox does not exit the VM permanently. Instead, it pushes the callee VA onto the virtual stack and executes `op=114` (`0x72`, `sub_1400c4778`), which sets up a synthetic native call frame in `sub_140015e68`:

```asm
0x140015e68: 49 90                      xchg r8, rax
0x140015e6a: 48 8b 44 11 20             mov  rax, qword ptr [rcx + rdx + 0x20] ; copy 0x110 bytes (34 QWORDs)
0x140015e6f: 41 50                      push r8                                ; of caller stack arguments
0x140015e71: 49 90                      xchg r8, rax                           ; below the suspended VM frame
0x140015e73: 58                         pop  rax                               ; so 5th..Nth Win64 stack args
0x140015e74: 4c 89 04 0c                mov  qword ptr [rsp + rcx], r8         ; sit at exact [rsp + 0x28..]
0x140015e7d: 48 83 c1 08                add  rcx, 8
0x140015e84: 48 81 f9 10 01 00 00       cmp  rcx, 0x110
0x140015e8e: 72 d8                      jb   0x140015e68
...                                     ; load RAX, RSI, RDI, RCX, RDX, R8, R9 from [rbp + 0x78..0xc0]
0x140015ef8: 6a 20                      push 0x20                              ; two's-complement -0x20:
0x140015efa: 48 f7 14 24                not  qword ptr [rsp]                   ; ~0x20 = -0x21
0x140015efe: 48 ff 04 24                inc  qword ptr [rsp]                   ; -0x21 + 1 = -0x20
0x140015f02: 48 03 24 24                add  rsp, qword ptr [rsp]              ; allocate 32-byte Win64 shadow space
0x140015f06: 48 8d 64 24 08             lea  rsp, [rsp + 8]
0x140015f0b: ff 55 00                   call qword ptr [rbp]                   ; invoke native callee / Windows API
0x140015f0e: 51                         push rcx                               ; return address lands here
...                                     ; paired inverse lea rcx, [rcx + 0x12] / [rcx - 0x12]
0x140015f2a: e9 ae e8 0a 00             jmp  0x1400c47dd                       ; write returned RAX into VM context, VIP += 1
```

This stack-cloning bridge solves a classic problem in partial virtualization: if a virtualized caller sets up 5th, 6th, and 7th stack arguments at `[RSP_caller + 0x20..0x38]` (as `sub_140001920` does when calling `BCryptDeriveKeyPBKDF2`), the active VM context frame sits *below* `RSP_caller`, so calling `[rbp]` directly at the current `RSP` would place the stack arguments at the wrong offset. By copying `0x110` bytes (`272` bytes) from `RSP_caller + 0x20` onto the bottom of the active stack and subtracting `0x20` bytes of shadow space before `call qword ptr [rbp]` at `0x140015f0b`, the native callee sees every Win64 register and stack argument at its exact ABI offset, and its `ret` lands directly at `0x140015f0e` to re-enter the VM interpreter at `VIP + 1`.

---

## 5. Central Dispatcher, Complete 116-Handler Table, and Bytecode Traces

### 5.1 Central Bytecode Dispatcher (`0x1400a88b0` -> `0x14002104f`) and Shared Return Stub (`sub_140021048`)

Every virtual instruction begins at `0x1400a88b0`, which fetches the 1-byte opcode from `[rsi]` into `rax`, caches four immediate bytes from `[rsi + 1]` into `ebx`, and jumps to `0x14002104f` to index into the 116-entry QWORD function pointer array at `0x1400e4050`:

```asm
0x1400a88b0: 48 0f b6 06          movzx rax, byte ptr [rsi]          ; rax = opcode (0..115)
0x1400a88b4: 9c                   pushfq
0x1400a88b5: 48 83 c5 37          add   rbp, 0x37                    ; flag-safe junk RBP arithmetic
0x1400a88b9: 9d                   popfq
0x1400a88ba: 48 8d 6d c9          lea   rbp, [rbp - 0x37]
0x1400a88be: 48 8b d8             mov   rbx, rax
0x1400a88c1: 8b 46 01             mov   eax, dword ptr [rsi + 1]     ; prefetch 4 operand bytes
0x1400a88c4: 53                   push  rbx
0x1400a88c5: 93                   xchg  ebx, eax                     ; ebx = [rsi + 1], rax = opcode
0x1400a88c6: 58                   pop   rax
0x1400a88c7: e9 83 87 f7 ff       jmp   0x14002104f

0x14002104f: 48 8d 15 00 00 00 00 lea   rdx, [rip]                   ; rdx = 0x140021056
0x140021056: 48 81 c2 fa 2f 0c 00 add   rdx, 0xc2ffa                 ; rdx = 0x1400e4050 (handler table)
0x14002105d: ff 24 c2             jmp   qword ptr [rdx + rax*8]      ; indirect handler dispatch
```

Non-exiting handlers do not duplicate the dispatcher tail inline. Instead, after advancing `rsi` (`VIP`) by their instruction length (`1`, `2`, `3`, `5`, or `9`), they jump back to `sub_140021048`, which routes through `0x1400b98a8` (`call 0x1400b98ee; add rbx, 0x1d733`) -> `0x1400d7010` -> `jmp 0x1400a88b0` to start the next fetch-decode cycle.

### 5.2 Complete 116-Entry Handler Table (`0x1400e4050 .. 0x1400e43ef`)

Reading all `116` QWORD pointers from `0x1400e4050` and executing parameterized stack-state probes against each handler recovered the complete virtual instruction set (`op=0` through `op=115`) with IDA-compatible handler function names:

| Op | Handler Function | RVA | Mnemonic | Mode | Byte Len | `SP` Delta | Operational Semantics (`[SP]` = top of byte-granular VM stack) |
|---|---|---|---|---|---|---|---|
| `0` | `sub_14001d1f8` | `0x01d1f8` | `PUSH_STK_1` | `u16` | `3` | `-1` | `u8 v = M8[SP + u16]; SP -= 1; M8[SP] = v` |
| `1` | `sub_14007bfe0` | `0x07bfe0` | `PUSH_STK_2` | `u16` | `3` | `-2` | `u16 v = M16[SP + u16]; SP -= 2; M16[SP] = v` |
| `2` | `sub_140052558` | `0x052558` | `PUSH_STK_4` | `u16` | `3` | `-4` | `u32 v = M32[SP + u16]; SP -= 4; M32[SP] = v` |
| `3` | `sub_1400db668` | `0x0db668` | `PUSH_STK_8` | `u16` | `3` | `-8` | `u64 v = M64[SP + u16]; SP -= 8; M64[SP] = v` |
| `4` | `sub_1400c57e8` | `0x0c57e8` | `POP_STK_1` | `u16` | `3` | `+1` | `u8 v = M8[SP]; M8[SP + u16] = v; SP += 1` |
| `5` | `sub_1400d4e38` | `0x0d4e38` | `POP_STK_2` | `u16` | `3` | `+2` | `u16 v = M16[SP]; M16[SP + u16] = v; SP += 2` |
| `6` | `sub_140065f20` | `0x065f20` | `POP_STK_4` | `u16` | `3` | `+4` | `u32 v = M32[SP]; M32[SP + u16] = v; SP += 4` |
| `7` | `sub_140067da0` | `0x067da0` | `POP_STK_8` | `u16` | `3` | `+8` | `u64 v = M64[SP]; M64[SP + u16] = v; SP += 8` |
| `8` | `sub_140008100` | `0x008100` | `PUSH_IMM_1` | `imm1` | `2` | `-1` | `SP -= 1; M8[SP] = imm8` |
| `9` | `sub_1400b72e0` | `0x0b72e0` | `PUSH_IMM_2` | `imm2` | `3` | `-2` | `SP -= 2; M16[SP] = imm16` |
| `10` | `sub_14000e9b0` | `0x00e9b0` | `PUSH_IMM_4` | `imm4` | `5` | `-4` | `SP -= 4; M32[SP] = imm32` |
| `11` | `sub_1400ace58` | `0x0ace58` | `PUSH_IMM_8` | `imm8` | `9` | `-8` | `SP -= 8; M64[SP] = imm64` |
| `12` | `sub_1400d63d0` | `0x0d63d0` | `SEXT_1_2` | `1` | `1` | `-1` | Pop `i8`, push sign-extended `i16` |
| `13` | `sub_1400c20a8` | `0x0c20a8` | `SEXT_2_4` | `1` | `1` | `-2` | Pop `i16`, push sign-extended `i32` |
| `14` | `sub_140019398` | `0x019398` | `SEXT_4_8` | `1` | `1` | `-4` | Pop `i32`, push sign-extended `i64` |
| `15` | `sub_1400584d8` | `0x0584d8` | `TRAP_15` | `1` | `trap` | `0` | Unused width-8 sign-extension slot (faults if reached) |
| `16` | `sub_140022588` | `0x022588` | `ZEXT_1_2` | `1` | `1` | `-1` | Pop `u8`, push zero-extended `u16` |
| `17` | `sub_1400dbf18` | `0x0dbf18` | `ZEXT_2_4` | `1` | `1` | `-2` | Pop `u16`, push zero-extended `u32` |
| `18` | `sub_1400d1ea8` | `0x0d1ea8` | `ZEXT_4_8` | `1` | `1` | `-4` | Pop `u32`, push zero-extended `u64` |
| `19` | `sub_1400da8e8` | `0x0da8e8` | `TRAP_19` | `1` | `trap` | `0` | Unused width-8 zero-extension slot |
| `20` | `sub_140017b40` | `0x017b40` | `TRAP_20` | `1` | `trap` | `0` | Reserved trap slot |
| `21` | `sub_1400d9a78` | `0x0d9a78` | `NIP_1` | `1` | `1` | `+1` | Remove second 1-byte item under top byte (`M8[SP+1] = M8[SP]; SP += 1`) |
| `22` | `sub_140064b68` | `0x064b68` | `NIP_2` | `1` | `1` | `+2` | Remove second 2-byte item under top word |
| `23` | `sub_14000ce90` | `0x00ce90` | `NIP_4` | `1` | `1` | `+4` | Remove second 4-byte item under top dword |
| `24` | `sub_140013300` | `0x013300` | `DUP_1` | `1` | `1` | `-1` | Duplicate top `u8` (`v = M8[SP]; SP -= 1; M8[SP] = v`) |
| `25` | `sub_1400132d0` | `0x0132d0` | `DUP_2` | `1` | `1` | `-2` | Duplicate top `u16` |
| `26` | `sub_1400c3108` | `0x0c3108` | `DUP_4` | `1` | `1` | `-4` | Duplicate top `u32` |
| `27` | `sub_1400c3c38` | `0x0c3c38` | `DUP_8` | `1` | `1` | `-8` | Duplicate top `u64` |
| `28` | `sub_14002fc30` | `0x02fc30` | `LOAD_1` | `1` | `1` | `+7` | Pop `u64 addr`, push `M8[addr]` |
| `29` | `sub_140009618` | `0x009618` | `LOAD_2` | `1` | `1` | `+6` | Pop `u64 addr`, push `M16[addr]` |
| `30` | `sub_1400bc798` | `0x0bc798` | `LOAD_4` | `1` | `1` | `+4` | Pop `u64 addr`, push `M32[addr]` |
| `31` | `sub_140062b50` | `0x062b50` | `LOAD_8` | `1` | `1` | `0` | Pop `u64 addr`, push `M64[addr]` |
| `32` | `sub_14001f198` | `0x01f198` | `STORE_1` | `1` | `1` | `+9` | Pop `u64 addr` at `[SP]`, pop `u8 val` at `[SP+8]`, write `M8[addr] = val` |
| `33` | `sub_140030dc8` | `0x030dc8` | `STORE_2` | `1` | `1` | `+10` | Pop `u64 addr`, pop `u16 val`, write `M16[addr] = val` |
| `34` | `sub_140016998` | `0x016998` | `STORE_4` | `1` | `1` | `+12` | Pop `u64 addr`, pop `u32 val`, write `M32[addr] = val` |
| `35` | `sub_140030c78` | `0x030c78` | `STORE_8` | `1` | `1` | `+16` | Pop `u64 addr`, pop `u64 val`, write `M64[addr] = val` |
| `36` | `sub_14001a340` | `0x01a340` | `ADD_1` | `1` | `1` | `+1` | Pop `u8 b, a`; push `(a + b) & 0xff` (no flags pushed) |
| `37` | `sub_1400b66c0` | `0x0b66c0` | `ADD_2` | `1` | `1` | `+2` | Pop `u16 b, a`; push `(a + b) & 0xffff` (no flags pushed) |
| `38` | `sub_14005a4a0` | `0x05a4a0` | `ADD_4` | `1` | `1` | `+4` | Pop `u32 b, a`; push `(a + b) & 0xffffffff` (no flags pushed) |
| `39` | `sub_1400be458` | `0x0be458` | `ADD_8` | `1` | `1` | `+8` | Pop `u64 b, a`; push `a + b` (pointer arithmetic, no flags pushed) |
| `40` | `sub_14001dc58` | `0x01dc58` | `ADD_F_1` | `1` | `1` | `-7` | Pop `u8 b, a`; push `u8(a + b)` then push 8-byte `RFLAGS` at `[SP]` |
| `41` | `sub_14000b2c8` | `0x00b2c8` | `ADD_F_2` | `1` | `1` | `-6` | Pop `u16 b, a`; push `u16(a + b)` then push 8-byte `RFLAGS` |
| `42` | `sub_140091340` | `0x091340` | `ADD_F_4` | `1` | `1` | `-4` | Pop `u32 b, a`; push `u32(a + b)` then push 8-byte `RFLAGS` |
| `43` | `sub_1400dc838` | `0x0dc838` | `ADD_F_8` | `1` | `1` | `0` | Pop `u64 b, a`; push `u64(a + b)` then push 8-byte `RFLAGS` |
| `44` | `sub_140022ff8` | `0x022ff8` | `SUB_F_1` | `1` | `1` | `-7` | Pop `u8 b` (`[SP]`), `u8 a` (`[SP+1]`); push `u8(a - b)` then push `RFLAGS` |
| `45` | `sub_140019da8` | `0x019da8` | `SUB_F_2` | `1` | `1` | `-6` | Pop `u16 b, a`; push `u16(a - b)` then push `RFLAGS` |
| `46` | `sub_14001f148` | `0x01f148` | `SUB_F_4` | `1` | `1` | `-4` | Pop `u32 b, a`; push `u32(a - b)` then push `RFLAGS` |
| `47` | `sub_14002bad8` | `0x02bad8` | `SUB_F_8` | `1` | `1` | `0` | Pop `u64 b, a`; push `u64(a - b)` then push `RFLAGS` |
| `48` | `sub_1400d1598` | `0x0d1598` | `NAND_1` | `1` | `1` | `+1` | Pop `u8 b, a`; push `~(a & b) & 0xff` (no flags pushed) |
| `49` | `sub_14000d878` | `0x00d878` | `NAND_2` | `1` | `1` | `+2` | Pop `u16 b, a`; push `~(a & b) & 0xffff` |
| `50` | `sub_140031080` | `0x031080` | `NAND_4` | `1` | `1` | `+4` | Pop `u32 b, a`; push `~(a & b) & 0xffffffff` |
| `51` | `sub_140085948` | `0x085948` | `NAND_8` | `1` | `1` | `+8` | Pop `u64 b, a`; push `~(a & b)` |
| `52` | `sub_1400740f8` | `0x0740f8` | `AND_F_1` | `1` | `1` | `-7` | Pop `u8 b, a`; push `u8(a & b)` then push `RFLAGS` |
| `53` | `sub_1400d31e8` | `0x0d31e8` | `AND_F_2` | `1` | `1` | `-6` | Pop `u16 b, a`; push `u16(a & b)` then push `RFLAGS` |
| `54` | `sub_140020cf8` | `0x020cf8` | `AND_F_4` | `1` | `1` | `-4` | Pop `u32 b, a`; push `u32(a & b)` then push `RFLAGS` |
| `55` | `sub_1400aff30` | `0x0aff30` | `AND_F_8` | `1` | `1` | `0` | Pop `u64 b, a`; push `u64(a & b)` then push `RFLAGS` |
| `56` | `sub_1400665f0` | `0x0665f0` | `OR_F_1` | `1` | `1` | `-7` | Pop `u8 b, a`; push `u8(a \| b)` then push `RFLAGS` |
| `57` | `sub_1400b1678` | `0x0b1678` | `OR_F_2` | `1` | `1` | `-6` | Pop `u16 b, a`; push `u16(a \| b)` then push `RFLAGS` |
| `58` | `sub_1400c4ff8` | `0x0c4ff8` | `OR_F_4` | `1` | `1` | `-4` | Pop `u32 b, a`; push `u32(a \| b)` then push `RFLAGS` |
| `59` | `sub_140081228` | `0x081228` | `OR_F_8` | `1` | `1` | `0` | Pop `u64 b, a`; push `u64(a \| b)` then push `RFLAGS` |
| `60` | `sub_14005a598` | `0x05a598` | `NOT_F_1` | `1` | `1` | `-8` | Invert `u8` in place (`~a`) and push `RFLAGS` |
| `61` | `sub_1400b06a8` | `0x0b06a8` | `NOT_F_2` | `1` | `1` | `-8` | Invert `u16` in place (`~a`) and push `RFLAGS` |
| `62` | `sub_1400c50c8` | `0x0c50c8` | `NOT_F_4` | `1` | `1` | `-8` | Invert `u32` in place (`~a`) and push `RFLAGS` |
| `63` | `sub_14000e180` | `0x00e180` | `NOT_F_8` | `1` | `1` | `-8` | Invert `u64` in place (`~a`) and push `RFLAGS` |
| `64` | `sub_140054088` | `0x054088` | `XOR_F_1` | `1` | `1` | `-7` | Pop `u8 b, a`; push `u8(a ^ b)` then push `RFLAGS` |
| `65` | `sub_14007b2c0` | `0x07b2c0` | `XOR_F_2` | `1` | `1` | `-6` | Pop `u16 b, a`; push `u16(a ^ b)` then push `RFLAGS` |
| `66` | `sub_1400603d8` | `0x0603d8` | `XOR_F_4` | `1` | `1` | `-4` | Pop `u32 b, a`; push `u32(a ^ b)` then push `RFLAGS` |
| `67` | `sub_14002f770` | `0x02f770` | `XOR_F_8` | `1` | `1` | `0` | Pop `u64 b, a`; push `u64(a ^ b)` then push `RFLAGS` |
| `68` | `sub_140025b58` | `0x025b58` | `SHL_1` | `1` | `1` | `+1` | Pop `u8 cnt`, shift `u8` left (`val << (cnt & 31)`) |
| `69` | `sub_1400c0548` | `0x0c0548` | `SHL_2` | `1` | `1` | `+1` | Pop `u8 cnt`, shift `u16` left |
| `70` | `sub_140022fb0` | `0x022fb0` | `SHL_4` | `1` | `1` | `+1` | Pop `u8 cnt`, shift `u32` left |
| `71` | `sub_140091328` | `0x091328` | `SHL_8` | `1` | `1` | `+1` | Pop `u8 cnt`, shift `u64` left |
| `72` | `sub_1400b2400` | `0x0b2400` | `SHL_F_1` | `1` | `1` | `-7` | Pop `u8 cnt`, shift `u8` left and push `RFLAGS` |
| `73` | `sub_140060970` | `0x060970` | `SHL_F_2` | `1` | `1` | `-7` | Pop `u8 cnt`, shift `u16` left and push `RFLAGS` |
| `74` | `sub_14002e478` | `0x02e478` | `SHL_F_4` | `1` | `1` | `-7` | Pop `u8 cnt`, shift `u32` left and push `RFLAGS` |
| `75` | `sub_14007f890` | `0x07f890` | `SHL_F_8` | `1` | `1` | `-7` | Pop `u8 cnt`, shift `u64` left and push `RFLAGS` |
| `76` | `sub_14001a8d0` | `0x01a8d0` | `SHR_1` | `1` | `1` | `+1` | Pop `u8 cnt`, logical shift `u8` right |
| `77` | `sub_140063448` | `0x063448` | `SHR_2` | `1` | `1` | `+1` | Pop `u8 cnt`, logical shift `u16` right (used to extract `ZF` at bit `6`) |
| `78` | `sub_14008af60` | `0x08af60` | `SHR_4` | `1` | `1` | `+1` | Pop `u8 cnt`, logical shift `u32` right |
| `79` | `sub_1400a81f0` | `0x0a81f0` | `SHR_8` | `1` | `1` | `+1` | Pop `u8 cnt`, logical shift `u64` right |
| `80` | `sub_140023208` | `0x023208` | `SAR_F_1` | `1` | `1` | `-7` | Pop `u8 cnt`, arithmetic right shift `i8` + push `RFLAGS` |
| `81` | `sub_1400ae9b0` | `0x0ae9b0` | `SAR_F_2` | `1` | `1` | `-7` | Pop `u8 cnt`, arithmetic right shift `i16` + push `RFLAGS` |
| `82` | `sub_140064a20` | `0x064a20` | `SAR_F_4` | `1` | `1` | `-7` | Pop `u8 cnt`, arithmetic right shift `i32` + push `RFLAGS` |
| `83` | `sub_1400881a8` | `0x0881a8` | `SAR_F_8` | `1` | `1` | `-7` | Pop `u8 cnt`, arithmetic right shift `i64` + push `RFLAGS` |
| `84` | `sub_140051598` | `0x051598` | `IMUL_1` | `1` | `1` | `0` | Signed `8`-bit widen/multiply |
| `85` | `sub_1400d9570` | `0x0d9570` | `IMUL_2` | `1` | `1` | `0` | Signed `16`-bit multiply |
| `86` | `sub_140074fb0` | `0x074fb0` | `IMUL_4` | `1` | `1` | `0` | Signed `32`-bit multiply |
| `87` | `sub_1400ad980` | `0x0ad980` | `IMUL_8` | `1` | `1` | `0` | Signed `64`-bit multiply |
| `88` | `sub_140007a90` | `0x007a90` | `MUL_F_1` | `1` | `1` | `-8` | Unsigned `8`-bit multiply + push `RFLAGS` |
| `89` | `sub_1400146e8` | `0x0146e8` | `MUL_F_2` | `1` | `1` | `-8` | Unsigned `16`-bit multiply + push `RFLAGS` |
| `90` | `sub_140009528` | `0x009528` | `MUL_F_4` | `1` | `1` | `-8` | Unsigned `32`-bit multiply + push `RFLAGS` |
| `91` | `sub_1400b2700` | `0x0b2700` | `MUL_F_8` | `1` | `1` | `-8` | Unsigned `64`-bit multiply + push `RFLAGS` |
| `92` | `sub_14001c0d8` | `0x01c0d8` | `DIV_1` | `1` | `1` | `+1` | Unsigned `8`-bit division |
| `93` | `sub_1400a9078` | `0x0a9078` | `DIV_2` | `1` | `1` | `+2` | Unsigned `16`-bit division |
| `94` | `sub_140032478` | `0x032478` | `DIV_4` | `1` | `1` | `+4` | Unsigned `32`-bit division |
| `95` | `sub_14000e430` | `0x00e430` | `DIV_8` | `1` | `1` | `+8` | Unsigned `64`-bit division |
| `96` | `sub_140085b08` | `0x085b08` | `DIV_F_1` | `1` | `1` | `-7` | Division (`1`-byte) + push `RFLAGS` |
| `97` | `sub_1400a6ae8` | `0x0a6ae8` | `DIV_F_2` | `1` | `1` | `-6` | Division (`2`-byte) + push `RFLAGS` |
| `98` | `sub_14008f848` | `0x08f848` | `DIV_F_4` | `1` | `1` | `-4` | Division (`4`-byte) + push `RFLAGS` |
| `99` | `sub_1400866a0` | `0x0866a0` | `DIV_F_8` | `1` | `1` | `0` | Division (`8`-byte) + push `RFLAGS` |
| `100` | `sub_1400718b8` | `0x0718b8` | `TRAP_100` | `1` | `trap` | `0` | Reserved trap slot |
| `101` | `sub_1400714b8` | `0x0714b8` | `TRAP_101` | `1` | `trap` | `0` | Reserved trap slot |
| `102` | `sub_1400170f0` | `0x0170f0` | `JNZ_REL32` | `rel32` | `5` | `+1` | Pop `u8 cond`; if `cond & 1`, `VIP = VIP + 5 + i32`, else `VIP += 5` |
| `103` | `sub_14000e190` | `0x00e190` | `VMEXIT_COND` | `1` | `1` | `+9 / exit` | Pop `u8 cond` and `u64 va`; exit to `va` via `sub_14001da18` if `cond & 1`, else `SP += 8; VIP += 1` |
| `104` | `sub_1400bf038` | `0x0bf038` | `JMP_REL32_SKIP` | `op104` | `5 + i32` | `0` | Unconditional `VIP = VIP + 5 + sext32(M32[VIP + 1])` (skips inline metadata bytes) |
| `105` | `sub_1400a61e0` | `0x0a61e0` | `VMEXIT_JMP` | `1` | `exit` | `exit` | Pop `u64 va`, restore `RFLAGS` + `R15..RAX` + `RSP_caller`, jump to `va` |
| `106` | `sub_14007f3d0` | `0x07f3d0` | `SP_ADJ` | `u16` | `3` | `+8` | Pop `u64 new_rsp`, update saved `RSP_caller` slot at `[SP + u16]` |
| `107` | `sub_140018990` | `0x018990` | `CHECK_107` | `imm4` | `5` | `0` | 5-byte stack cookie / alignment check no-op |
| `108` | `sub_14001f888` | `0x01f888` | `TRAP_108` | `1` | `trap` | `0` | Reserved trap slot |
| `109` | `sub_140010240` | `0x010240` | `VMENTER_REINIT` | `1` | `reinit` | `-384` | Context re-initialization entry (`sub_140010240` -> `sub_140060d60`) |
| `110` | `sub_140016468` | `0x016468` | `VMEXIT_CALL_110` | `1` | `exit` | `exit` | Indirect call exit variant |
| `111` | `sub_140021048` | `0x021048` | `VM_NOP` | `1` | `1` | `0` | Direct dispatch loop trampoline (`sub_140021048`) |
| `112` | `sub_14001da18` | `0x01da18` | `VMEXIT_IND` | `1` | `exit` | `exit` | Direct entry into restoration core `sub_14001da18` |
| `113` | `sub_140083828` | `0x083828` | `VMEXIT_113` | `1` | `exit` | `exit` | Alternate indirect VM exit |
| `114` | `sub_1400c4778` | `0x0c4778` | `VMEXIT_CALL` | `1` | `1` | `call` | Pop `u64 callee`, clone `0x110` stack bytes in `sub_140015e68`, call `callee`, store `RAX`, `VIP += 1` |
| `115` | `sub_1400d58b8` | `0x0d58b8` | `VM_GUARD_PREFIX` | `rel16` | `3` | `0` | `73 01 00` function-entry anti-tamper check (`cpuid` + `0x9e3779b97f4a7c15` hash + heap state) |

### 5.3 Bytecode Trace 1: `sub_140001050` (`mainCRTStartup`, Hooks `#1` and `#2`)

`sub_140001050` spans `18` bytes (`0x140001050..0x140001061`) and contains two consecutive VM hooks (`0x140001050` -> `sub_1400a5aa8` -> `VIP = 0x1400e0650`, and `0x140001059` -> `sub_140026c90` -> `VIP = 0x1400e8830`):

```text
; === Hook #1 of sub_140001050 (VIP = 0x1400e0650) ===
0x1400e0650: 73 01 00                   [115] VM_GUARD_PREFIX  idx=1             ; verify loader heap state
0x1400e0653: 07 c0 00  (x24 .. e0698)   [  7] POP_STK_8        0xc0              ; shift 24-QWORD context up by 0xc0
0x1400e069b: 03 98 00                   [  3] PUSH_STK_8       0x98              ; push RSP_caller (SP = -8)
0x1400e069e: 0b 28 00 00 00 00 00 00 00 [ 11] PUSH_IMM_8       0x28              ; push 0x28 (SP = -16)
0x1400e06a7: 2f                         [ 47] SUB_F_8                            ; [SP] = RFLAGS, [SP+8] = RSP_caller - 0x28
0x1400e06a8: 07 48 00                   [  7] POP_STK_8        0x48              ; write RFLAGS to slot +0x38 (SP = -8)
0x1400e06ab: 6a a0 00                   [106] SP_ADJ           0xa0              ; commit RSP_caller - 0x28 to slot +0x98 (SP = 0)
0x1400e06ae: 68 00 00 00 00             [104] JMP_REL32_SKIP   0x1400e06b3 (+0)  ; 5-byte call barrier
0x1400e06b3: 0b 30 13 00 40 01 00 00 00 [ 11] PUSH_IMM_8       0x140001330       ; push sub_140001330
0x1400e06bc: 72                         [114] VMEXIT_CALL                        ; call sub_140001330(), RAX = exit_code
0x1400e06bd: 68 01 00 00 00 00          [104] JMP_REL32_SKIP   0x1400e06c3 (+1)  ; skip 1-byte post-call tag (0x00)
0x1400e06c3: 0b 59 10 00 40 01 00 00 00 [ 11] PUSH_IMM_8       0x140001059       ; push Hook #2 address
0x1400e06cc: 69                         [105] VMEXIT_JMP                         ; exit VM to 0x140001059

; === Hook #2 of sub_140001050 (VIP = 0x1400e8830) ===
0x1400e8830: 07 c0 00  (x24 .. e8875)   [  7] POP_STK_8        0xc0              ; shift 24-QWORD context up by 0xc0
0x1400e8878: 02 b8 00                   [  2] PUSH_STK_4       0xb8              ; push 32-bit EAX (SP = -4)
0x1400e887b: 0b 00 00 00 00 00 00 00 00 [ 11] PUSH_IMM_8       0x0               ; push 64-bit 0 (SP = -12)
0x1400e8884: 07 bc 00                   [  7] POP_STK_8        0xbc              ; zero all 64 bits of RCX (-0x0c + 0xbc = +0xb0)
0x1400e8887: 06 b4 00                   [  6] POP_STK_4        0xb4              ; write EAX into ECX (-4 + 0xb4 = +0xb0) -> mov ecx, eax
0x1400e888a: 68 00 00 00 00             [104] JMP_REL32_SKIP   0x1400e888f (+0)
0x1400e888f: 0b 61 10 00 40 01 00 00 00 [ 11] PUSH_IMM_8       0x140001061       ; RIP-relative base
0x1400e8898: 0b af 3f 00 00 00 00 00 00 [ 11] PUSH_IMM_8       0x3faf            ; RIP displacement to IAT
0x1400e88a1: 27                         [ 39] ADD_8                              ; 0x140001061 + 0x3faf = 0x140005010 (ExitProcess IAT)
0x1400e88a2: 1f                         [ 31] LOAD_8                             ; read M64[0x140005010]
0x1400e88a3: 07 20 00                   [  7] POP_STK_8        0x20              ; stash target in scratch slot +0x18
0x1400e88a6: 03 18 00                   [  3] PUSH_STK_8       0x18              ; reload target onto top of stack
0x1400e88a9: 72                         [114] VMEXIT_CALL                        ; call ExitProcess(ecx)
0x1400e88aa: 68 00 00 00 00             [104] JMP_REL32_SKIP   0x1400e88af (+0)
0x1400e88af: 0b 61 10 00 40 01 00 00 00 [ 11] PUSH_IMM_8       0x140001061
0x1400e88b8: 69                         [105] VMEXIT_JMP                         ; exit to int3 at 0x140001061
```

Look at the exact stack-offset arithmetic in `0x1400e8878..0x1400e8887`:
1. `PUSH_STK_4 0xb8` reads the low 32 bits of `RAX` (`EAX`) and decrements `SP` from `0` to `-4`.
2. `PUSH_IMM_8 0x0` pushes eight zero bytes, decrementing `SP` from `-4` to `-12` (`-0x0c`).
3. `POP_STK_8 0xbc` writes those eight zero bytes to `SP + 0xbc = -0x0c + 0xbc = +0xb0` (`RCX`), zeroing all 64 bits of `RCX`, and increments `SP` back to `-4`.
4. `POP_STK_4 0xb4` writes the 4-byte `EAX` value to `SP + 0xb4 = -0x04 + 0xb4 = +0xb0` (`ECX`), incrementing `SP` to `0`.
That four-instruction sequence is Virbox's exact zero-extending translation of x86-64 `mov ecx, eax` (`89 c1`). Next, `0x140001061 + 0x3faf = 0x140005010` reconstructs the RIP-relative IAT load of `ExitProcess`, proving that the original compiler emitted `sub rsp, 0x28; call sub_140001330; mov ecx, eax; call sub_140001ba7; int3`.

### 5.4 Bytecode Trace 2: Complete VM Loop Inside `sub_140001880` (`ct_memcmp`, `0x1400e8168..0x1400e82ff`)

Unlike most functions in `.text` where loop back-edges remain in native x86-64, `sub_140001880` (`ct_memcmp`) was absorbed **entirely** into a single self-contained bytecode program (`VIP = 0x1400e8168..0x1400e82ff`, `408` bytes, `142` virtual instructions including the 24-instruction context shift) with its own internal `JNZ_REL32` (`op=102`) loop:

```text
0x1400e8168: 730100               [115] VM_GUARD_PREFIX  idx=1
0x1400e816b: 07c000 (x24..e81b0)  [  7] POP_STK_8        0xc0              ; hoist 192B context frame
; --- Prologue: M8[RSP_caller + 0x18] = 0; R9 = RDX; test R8, R8; je 0x1400e8296 ---
0x1400e81b3: 0800                 [  8] PUSH_IMM_1       0x0               ; 0u8 (SP=-1)
0x1400e81b5: 039900               [  3] PUSH_STK_8       0x99              ; RSP_caller (-1 + 0x99 = +0x98)
0x1400e81b8: 0b1800000000000000   [ 11] PUSH_IMM_8       0x18
0x1400e81c1: 27                   [ 39] ADD_8                              ; RSP_caller + 0x18
0x1400e81c2: 20                   [ 32] STORE_1                            ; M8[RSP_caller + 0x18] = 0
0x1400e81c3: 03a800               [  3] PUSH_STK_8       0xa8              ; RDX
0x1400e81c6: 077800               [  7] POP_STK_8        0x78              ; R9 = RDX (-8 + 0x78 = +0x70)
0x1400e81c9: 037800               [  3] PUSH_STK_8       0x78              ; R8 (+0x78)
0x1400e81cc: 038000               [  3] PUSH_STK_8       0x80              ; R8 (-8 + 0x80 = +0x78)
0x1400e81cf: 37                   [ 55] AND_F_8                            ; R8 & R8 -> flags + value
0x1400e81d0: 074800               [  7] POP_STK_8        0x48              ; write RFLAGS to slot +0x38 (-0x10 + 0x48 = +0x38)
0x1400e81d3: 072000               [  7] POP_STK_8        0x20              ; discard (R8 & R8) to scratch +0x18
0x1400e81d6: 013800               [  1] PUSH_STK_2       0x38              ; load low 16b of RFLAGS
0x1400e81d9: 0806                 [  8] PUSH_IMM_1       0x6
0x1400e81db: 4d                   [ 77] SHR_2                              ; RFLAGS >> 6 (bit 0 = ZF)
0x1400e81dc: 15                   [ 21] NIP_1                              ; narrow u16 -> u8
0x1400e81dd: 0801                 [  8] PUSH_IMM_1       0x1
0x1400e81df: 34                   [ 52] AND_F_1                            ; ZF & 1
0x1400e81e0: 072100               [  7] POP_STK_8        0x21              ; discard AND_F_1 flags, leave u8 ZF
0x1400e81e3: 66ae000000           [102] JNZ_REL32        0x1400e8296 (+174); if R8 == 0, jump to epilogue
; --- Pre-loop pointer delta: R9 = R9 - RCX ---
0x1400e81e8: 037000               [  3] PUSH_STK_8       0x70              ; R9
0x1400e81eb: 03b800               [  3] PUSH_STK_8       0xb8              ; RCX (-8 + 0xb8 = +0xb0)
0x1400e81ee: 2f                   [ 47] SUB_F_8                            ; R9 - RCX
0x1400e81ef: 074800               [  7] POP_STK_8        0x48              ; update RFLAGS
0x1400e81f2: 077800               [  7] POP_STK_8        0x78              ; R9 = R9 - RCX
; --- Loop body @ 0x1400e81f5: acc |= (M8[RCX + R9] ^ M8[RCX]); RCX++; R8-- ---
0x1400e81f5: 039800               [  3] PUSH_STK_8       0x98              ; RSP_caller
0x1400e81f8: 0b1800000000000000   [ 11] PUSH_IMM_8       0x18
0x1400e8201: 27                   [ 39] ADD_8
0x1400e8202: 1c                   [ 28] LOAD_1                             ; M8[RSP_caller + 0x18]
0x1400e8203: 10                   [ 16] ZEXT_1_2
0x1400e8204: 11                   [ 17] ZEXT_2_4
0x1400e8205: 0b0000000000000000   [ 11] PUSH_IMM_8       0x0
0x1400e820e: 07b400               [  7] POP_STK_8        0xb4
0x1400e8211: 06ac00               [  6] POP_STK_4        0xac              ; RDX = zext(M8[RSP_caller + 0x18])
0x1400e8214: 037000               [  3] PUSH_STK_8       0x70              ; R9
0x1400e8217: 03b800               [  3] PUSH_STK_8       0xb8              ; RCX
0x1400e821a: 27                   [ 39] ADD_8                              ; RCX + R9 (= b + i)
0x1400e821b: 1c                   [ 28] LOAD_1                             ; M8[RCX + R9]
0x1400e821c: 10                   [ 16] ZEXT_1_2
0x1400e821d: 11                   [ 17] ZEXT_2_4
0x1400e821e: 0b0000000000000000   [ 11] PUSH_IMM_8       0x0
0x1400e8227: 07c400               [  7] POP_STK_8        0xc4
0x1400e822a: 06bc00               [  6] POP_STK_4        0xbc              ; RAX = zext(M8[RCX + R9])
0x1400e822d: 00b800               [  0] PUSH_STK_1       0xb8              ; AL
0x1400e8230: 03b100               [  3] PUSH_STK_8       0xb1              ; RCX (= a + i)
0x1400e8233: 1c                   [ 28] LOAD_1                             ; M8[RCX]
0x1400e8234: 40                   [ 64] XOR_F_1                            ; AL ^ M8[RCX]
0x1400e8235: 074100               [  7] POP_STK_8        0x41              ; RFLAGS
0x1400e8238: 04b900               [  4] POP_STK_1        0xb9              ; AL = AL ^ M8[RCX]
0x1400e823b: 03b000               [  3] PUSH_STK_8       0xb0              ; RCX
0x1400e823e: 0b0100000000000000   [ 11] PUSH_IMM_8       0x1
0x1400e8247: 27                   [ 39] ADD_8                              ; RCX + 1
0x1400e8248: 07b800               [  7] POP_STK_8        0xb8              ; RCX++
0x1400e824b: 00b800               [  0] PUSH_STK_1       0xb8              ; AL (diff)
0x1400e824e: 00a900               [  0] PUSH_STK_1       0xa9              ; DL (old acc)
0x1400e8251: 38                   [ 56] OR_F_1                             ; AL | DL
0x1400e8252: 074100               [  7] POP_STK_8        0x41              ; RFLAGS
0x1400e8255: 04b900               [  4] POP_STK_1        0xb9              ; AL = AL | DL
0x1400e8258: 00b800               [  0] PUSH_STK_1       0xb8              ; AL
0x1400e825b: 039900               [  3] PUSH_STK_8       0x99              ; RSP_caller
0x1400e825e: 0b1800000000000000   [ 11] PUSH_IMM_8       0x18
0x1400e8267: 27                   [ 39] ADD_8
0x1400e8268: 20                   [ 32] STORE_1                            ; M8[RSP_caller + 0x18] = AL
0x1400e8269: 037800               [  3] PUSH_STK_8       0x78              ; R8
0x1400e826c: 0b0100000000000000   [ 11] PUSH_IMM_8       0x1
0x1400e8275: 2f                   [ 47] SUB_F_8                            ; R8 - 1
0x1400e8276: 074800               [  7] POP_STK_8        0x48              ; RFLAGS
0x1400e8279: 078000               [  7] POP_STK_8        0x80              ; R8--
0x1400e827c: 013800               [  1] PUSH_STK_2       0x38              ; RFLAGS[15:0]
0x1400e827f: 0806                 [  8] PUSH_IMM_1       0x6
0x1400e8281: 4d                   [ 77] SHR_2                              ; extract ZF (bit 6)
0x1400e8282: 15                   [ 21] NIP_1
0x1400e8283: 0801                 [  8] PUSH_IMM_1       0x1
0x1400e8285: 34                   [ 52] AND_F_1                            ; zf = (RFLAGS >> 6) & 1
0x1400e8286: 072100               [  7] POP_STK_8        0x21
0x1400e8289: 18                   [ 24] DUP_1                              ; duplicate zf
0x1400e828a: 30                   [ 48] NAND_1                             ; ~(zf & zf) = ~zf
0x1400e828b: 0801                 [  8] PUSH_IMM_1       0x1
0x1400e828d: 34                   [ 52] AND_F_1                            ; (!zf) & 1
0x1400e828e: 072100               [  7] POP_STK_8        0x21
0x1400e8291: 665fffffff           [102] JNZ_REL32        0x1400e81f5 (-161); loop if R8 != 0
; --- Epilogue @ 0x1400e8296: EAX = (M8[RSP_caller + 0x18] == 0); ret ---
0x1400e8296: 039800               [  3] PUSH_STK_8       0x98              ; load M8[RSP_caller + 0x18] into ECX
...
0x1400e82ce: 00b000               [  0] PUSH_STK_1       0xb0              ; CL
0x1400e82d1: 00b100               [  0] PUSH_STK_1       0xb1              ; CL
0x1400e82d4: 34                   [ 52] AND_F_1                            ; test cl, cl -> RFLAGS
0x1400e82d5: 074100               [  7] POP_STK_8        0x41
0x1400e82d8: 041900               [  4] POP_STK_1        0x19
0x1400e82db: 013800               [  1] PUSH_STK_2       0x38              ; extract ZF = (CL == 0)
0x1400e82de: 0806                 [  8] PUSH_IMM_1       0x6
0x1400e82e0: 4d                   [ 77] SHR_2
0x1400e82e1: 15                   [ 21] NIP_1
0x1400e82e2: 0801                 [  8] PUSH_IMM_1       0x1
0x1400e82e4: 34                   [ 52] AND_F_1
0x1400e82e5: 072100               [  7] POP_STK_8        0x21
0x1400e82e8: 04b900               [  4] POP_STK_1        0xb9              ; AL = ZF (sete al; movzx eax, al)
0x1400e82eb: 039800               [  3] PUSH_STK_8       0x98              ; RSP_caller
0x1400e82ee: 1f                   [ 31] LOAD_8                             ; return_addr = M64[RSP_caller]
0x1400e82ef: 03a000               [  3] PUSH_STK_8       0xa0              ; RSP_caller
0x1400e82f2: 0b0800000000000000   [ 11] PUSH_IMM_8       0x8
0x1400e82fb: 27                   [ 39] ADD_8                              ; RSP_caller + 8
0x1400e82fc: 6aa800               [106] SP_ADJ           0xa8              ; commit RSP_caller += 8
0x1400e82ff: 69                   [105] VMEXIT_JMP                         ; return to caller
```

Look at `0x1400e8289..0x1400e8291`: because Virbox only provides `JNZ_REL32` (`op=102`) and no separate `JZ_REL32` opcode, it implements `jne` (`ZF == 0`) by extracting `zf = (RFLAGS >> 6) & 1`, duplicating the byte with `DUP_1`, inverting it via `NAND_1` (`~(zf & zf)`), masking bit `0` via `AND_F_1` with `1`, and branching backward `-161` bytes to `0x1400e81f5`.

---

## 6. Interpreter Internals: Handler Mutation, Algebraic Reduction, and `op=115` Guard

### 6.1 Six Mutation Idioms Inside `.text@0x6000`

Every handler in `.text@0x6000` wraps a compact 4-to-7 instruction semantic core inside roughly `130..160` mutated x86-64 instructions generated from six mechanical templates:
1. **5-instruction `push reg` expansion:** Rather than `push rdx`, Virbox emits `xchg rdx, rbx; lea rsp, [rsp - 8]; mov [rsp], rdx; mov rdx, rbx; mov rbx, [rsp]`.
2. **Position-independent `call $+0x11` dispatch:** Every entry stub executes `call next_sub` (`mov rbx, [rsp]; ret`), adds a signed 32-bit offset (`add rbx, imm32`), swaps the target onto `[rsp]`, and jumps indirectly via `jmp rcx` / `jmp rbx` / `jmp rdx`.
3. **Paired inverse `lea` dead code:** `push rax; mov rax, [rsp + 8]; lea rax, [rax + K]; lea rax, [rax - K]; mov [rsp + 8], rax; mov rax, [rsp]; lea rsp, [rsp + 8]` reads and writes a stack slot with zero net modification and zero flag impact.
4. **Flag-wrapped `RBP` perturbation:** `pushfq; add rbp, K; popfq; lea rbp, [rbp - K]` perturbs `RBP` and hardware flags, then restores both.
5. **Empty stack-frame cycles:** `push rbp; mov rbp, rsp; leave` executes between core operations as a 5-byte architectural no-op.
6. **Two's-complement stack allocation:** Rather than `sub rsp, 8` (which clobbers `RFLAGS` and matches standard signatures), handlers allocate `N` bytes via `push N; not qword ptr [rsp]; inc qword ptr [rsp]; add rsp, qword ptr [rsp]; lea rsp, [rsp + 8]`, computing `-N = ~N + 1` on top of the stack before adding `-N` to `RSP` and discarding the scratch QWORD.

### 6.2 Handler Analysis 1: `op=3` (`PUSH_STK_8`, `sub_1400db668` -> `0x140080c90`)

`sub_1400db668` (`159` instructions total) jumps through `0x140030b68` (`call 0x140030bc1; add rbx, 0xa2f20`) -> `0x1400d3ad0` into its semantic core at `0x140080c90`:

```asm
; Raw semantic core of sub_1400db668 (op=3, PUSH_STK_8) at 0x140080c90
0x140080c90: 48 0f b7 56 01       movzx rdx, word ptr [rsi + 1]     ; rdx = u16 stack offset
...                               ; [paired inverse lea rbx, [rbx + 0x2b] / [rbx - 0x2b]]
0x140080cb1: 48 93                xchg  rbx, rax
0x140080cb3: 48 8b 04 14          mov   rax, qword ptr [rsp + rdx]  ; read M64[SP_before + u16]
0x140080cb7: 53                   push  rbx
0x140080cb8: 48 93                xchg  rbx, rax                    ; rbx = M64[SP_before + u16]
0x140080cba: 58                   pop   rax
0x140080cbb: 6a 08                push  8                           ; compute -8 = ~8 + 1:
0x140080cbd: 48 f7 14 24          not   qword ptr [rsp]             ; [rsp] = -9
0x140080cc1: 48 ff 04 24          inc   qword ptr [rsp]             ; [rsp] = -8
0x140080cc5: 48 03 24 24          add   rsp, qword ptr [rsp]        ; rsp = (SP_before - 8) - 8
0x140080cc9: 48 8d 64 24 08       lea   rsp, [rsp + 8]              ; rsp = SP_before - 8
0x140080cce: 48 89 1c 24          mov   qword ptr [rsp], rbx        ; M64[SP_after] = value
...                               ; [paired inverse lea rdx, [rdx + 0x52] / [rdx - 0x52]]
0x140080cee: 48 83 c6 03          add   rsi, 3                      ; VIP += 3
0x140080d0e: e9 35 03 fa ff       jmp   sub_140021048               ; return to central dispatcher
```

Algebraic reduction after eliminating dead stack peeks and two's-complement negation:

```asm
movzx rdx, word ptr [rsi + 1]
mov   rbx, qword ptr [rsp + rdx]
sub   rsp, 8
mov   qword ptr [rsp], rbx
add   rsi, 3
jmp   0x1400a88b0
```

### 6.3 Handler Analysis 2: `op=7` (`POP_STK_8`, `sub_140067da0` -> `0x140013400`)

`sub_140067da0` (`154` instructions total) routes through `0x14005ff48` (`add rbx, -0x2c9d0`) -> `0x1400335c0` into `0x140013400`:

```asm
; Raw semantic core of sub_140067da0 (op=7, POP_STK_8) at 0x140013400
0x140013400: 48 0f b7 56 01       movzx rdx, word ptr [rsi + 1]     ; rdx = u16 stack offset
...                               ; [paired inverse lea rax, [rax + 0x32] / [rax - 0x32]]
0x140013421: 48 87 cb             xchg  rbx, rcx
0x140013424: 48 8b 0c 24          mov   rcx, qword ptr [rsp]        ; read M64[SP_before]
0x140013428: 53                   push  rbx
0x140013429: 48 87 cb             xchg  rbx, rcx                    ; rbx = M64[SP_before]
0x14001342c: 59                   pop   rcx
0x14001342d: 48 89 1c 14          mov   qword ptr [rsp + rdx], rbx  ; M64[SP_before + u16] = rbx
0x140013431: 55                   push  rbp
0x140013432: 48 8b ec             mov   rbp, rsp
0x140013435: c9                   leave                             ; no-op frame cycle
0x140013436: 48 83 c4 08          add   rsp, 8                      ; SP_after = SP_before + 8
0x140013456: 48 83 c6 03          add   rsi, 3                      ; VIP += 3
0x14001345f: e9 e4 db 00 00       jmp   sub_140021048
```

Notice that `mov qword ptr [rsp + rdx], rbx` (`0x14001342d`) executes **before** `add rsp, 8` (`0x140013436`). That ordering proves why `POP_STK_w u16` addresses `[SP_before + u16]` rather than `[SP_after + u16]`, so popping an 8-byte value into context slot `+0x38` (`RFLAGS`) when `SP_before = -8` encodes `07 40 00` (`-8 + 0x40 = +0x38`), and when `SP_before = -16` encodes `07 48 00` (`-16 + 0x48 = +0x38`).

### 6.4 Handler Analysis 3: `op=11` (`PUSH_IMM_8`, `sub_1400ace58` -> `0x140025758`)

`sub_1400ace58` (`133` instructions total) routes through `0x140032498` (`add rbx, 0x358f8`) -> `0x140067dc0` into `0x140025758`:

```asm
; Raw semantic core of sub_1400ace58 (op=11, PUSH_IMM_8) at 0x140025758
0x140025758: 48 92                xchg  rdx, rax
0x14002575a: 48 8b 46 01          mov   rax, qword ptr [rsi + 1]    ; read 8-byte immediate from VIP + 1
0x14002575e: 52                   push  rdx
0x14002575f: 48 92                xchg  rdx, rax                    ; rdx = imm64
0x140025761: 58                   pop   rax
0x140025762: 6a 08                push  8                           ; SP -= 8 via ~8 + 1
0x140025764: 48 f7 14 24          not   qword ptr [rsp]
0x140025768: 48 ff 04 24          inc   qword ptr [rsp]
0x14002576c: 48 03 24 24          add   rsp, qword ptr [rsp]
0x140025770: 48 8d 64 24 08       lea   rsp, [rsp + 8]
0x140025775: 48 89 14 24          mov   qword ptr [rsp], rdx        ; M64[SP_after] = imm64
0x140025779: 48 8b ff             mov   rdi, rdi                    ; 3-byte NOP
0x14002577c: 48 83 c6 09          add   rsi, 9                      ; VIP += 9 (1B op + 8B imm64)
0x140025780: 55                   push  rbp
0x140025781: 48 8b ec             mov   rbp, rsp
0x140025784: c9                   leave
0x140025785: e9 be b8 ff ff       jmp   sub_140021048
```

### 6.5 Handler Analysis 4: `op=39` (`ADD_8`, `sub_1400be458` -> `0x140085c28`)

`sub_1400be458` (`146` instructions total) routes through `0x14002d8f8` (`add rbx, 0x9e7d1`) -> `0x1400cc0f8` into `0x140085c28`:

```asm
; Raw semantic core of sub_1400be458 (op=39, ADD_8) at 0x140085c28
0x140085c28: 48 87 f2             xchg  rdx, rsi
0x140085c2b: 48 8b 34 24          mov   rsi, qword ptr [rsp]        ; temporarily borrow VIP reg RSI
0x140085c2f: 52                   push  rdx                         ; to load top operand b = M64[SP]
0x140085c30: 48 87 f2             xchg  rdx, rsi                    ; rdx = b, rsi = VIP restored
0x140085c33: 5e                   pop   rsi
0x140085c34: 48 83 c4 08          add   rsp, 8                      ; pop b (SP += 8)
...                               ; [paired inverse lea rax, [rax + 0x62] / [rax - 0x62]]
0x140085c54: 48 01 14 24          add   qword ptr [rsp], rdx        ; M64[SP] = a + b (no RFLAGS push)
...                               ; [paired inverse lea rcx, [rcx + 5] / [rcx - 5]]
0x140085c74: 48 83 c6 01          add   rsi, 1                      ; VIP += 1
0x140085c94: e9 af b3 f9 ff       jmp   sub_140021048
```

Unlike `ADD_F_8` (`op=43`, `sub_1400dc838`), which executes `pushfq` after `add [rsp], rdx` so native flag modifications can be committed to slot `+0x38`, `ADD_8` (`op=39`) discards processor flags and is emitted exclusively for address calculations (`RSP_caller + disp`, `RIP_anchor + disp`, `RCX + R9`) and non-flag loop pointer increments.

### 6.6 Handler Analysis 5: `op=50` (`NAND_4`, `sub_140031080` -> `0x140014a50`)

`sub_140031080` (`151` instructions total) routes through `0x1400b4ae0` (`add rbx, -0xa76ef`) -> `0x14000d438` into `0x140014a50`, demonstrating how Virbox synthesizes `NAND` via De Morgan's law:

```asm
; Raw semantic core of sub_140031080 (op=50, NAND_4) at 0x140014a50
0x140014a50: 48 8b d3             mov   rdx, rbx
0x140014a53: 8b 1c 24             mov   ebx, dword ptr [rsp]        ; b = M32[SP]
0x140014a56: 52                   push  rdx
0x140014a57: 87 da                xchg  edx, ebx                    ; edx = b
0x140014a59: 5b                   pop   rbx
0x140014a5a: 48 83 c4 04          add   rsp, 4                      ; pop 4-byte b (SP += 4)
0x140014a63: f7 14 24             not   dword ptr [rsp]             ; M32[SP] = ~a
...                               ; [paired inverse lea rax, [rax + 0x6f] / [rax - 0x6f]]
0x140014a82: f7 d2                not   edx                         ; edx = ~b
...                               ; [flag-safe add rbp, 0x40 / lea rbp, [rbp - 0x40]]
0x140014a8e: 09 14 24             or    dword ptr [rsp], edx        ; M32[SP] = (~a) | (~b) == ~(a & b)
0x140014a9b: 48 83 c6 01          add   rsi, 1                      ; VIP += 1
0x140014abb: e9 88 c5 00 00       jmp   sub_140021048
```

Rather than computing `and [rsp], edx; not dword ptr [rsp]`, Virbox inverts both 32-bit inputs separately (`not dword ptr [rsp]` and `not edx`) and combines them with `or dword ptr [rsp], edx`, realizing:
$$(\neg a) \lor (\neg b) \equiv \neg(a \land b)$$
Across the bytecode corpus, Virbox uses `NAND_1`..`NAND_8` (`op=48..51`) with duplicated inputs (`DUP_w; NAND_w`) to compute bitwise `NOT` without touching `RFLAGS` (for example, `not ebx` in `sub_140001920`, `not eax` in `sub_140001a10`, and condition inversion `~zf & 1` in `sub_140001880`).

### 6.7 Inline Displacement (`op=104`) and the `op=115` Anti-Tamper Guard (`sub_1400d58b8`)

Two non-arithmetic opcodes govern structural control flow inside bytecode blocks:

1. **`op=104` (`sub_1400bf038` -> `0x140058328`):** Disassembling `0x140058328..0x140058394` shows `mov ecx, dword ptr [rsi + 1]; xchg ecx, eax; cdqe; add rsi, rax; add rsi, 5; jmp sub_140021048`. That is a signed 32-bit unconditional relative jump (`VIP = VIP + 5 + sext32(disp32)`). Virbox emits `68 00 00 00 00` (`disp32 = 0`, advancing `VIP` by `5`) before every `VMEXIT_CALL`, and `68 01 00 00 00 00` (`disp32 = +1`, advancing `VIP` by `6` over a 1-byte inline call-site tag `0x00`) immediately after `VMEXIT_CALL`.
2. **`op=115` (`sub_1400d58b8`, `73 01 00`):** Placed exclusively at the first instruction of all `14` function-entry bytecode blocks (`guard=Yes` in Section 7.3), `sub_1400d58b8` reads the 16-bit guard index `word ptr [rsi + 1]` (`0x0001` at `0x1400117c6`), aligns `rsp` (`and rsp, -16`), and executes a three-part runtime integrity check:
   - **Global state mixing (`0x1400bdec0 -> 0x1400c4cc8`):** Reads loader globals `[0x1400e7e18]` and `[0x1400e7e10]` in `.data@0xdf000` and mixes them with the 64-bit golden-ratio constant `0x9e3779b97f4a7c15` (`movabs rbx, 0x9e3779b97f4a7c15; ror rcx, 0x0d; xor rcx, rdi`).
   - **CPUID leaf-0 check (`0x1400d4f54..0x1400d5085`):** Loads constants `0x5d600125` and `0x5d600124`, executes `xor ecx, ecx; cpuid` at `0x1400d4f9a`, masks `and ecx, 0xff0; cmp ecx, 0xfe0; cmovne edx, eax`, and folds the result into the state hash.
   - **Loader heap verification (`0x1400dd060..0x1400dd075`):** Dereferences `mov eax, dword ptr [r9 + 4]` on the unpacker-allocated heap block at `0x10000167000` (`test r8d, r8d`). When the Virbox unpacker initialized normally, `op=115` simply advances `RSI` by `3` bytes (`VIP + 3`) to the `24 x POP_STK_8 0xc0` sequence without modifying any guest register. If a debugger jumps into a function in a cold memory dump where `[r9 + 4]` is uninitialized or zero, `op=115` silently diverts `RSI` into a decoy bytecode routine (`0x1400dfc98..0x1400dfe20`) that loops dereferencing `[RBP + 0x20]` (`0x1400dfdd3: PUSH_STK_8 0xb8; LOAD_8; POP_STK_8 0xb8`) until an access violation crashes the process far away from the real function.

---

## 7. Hybrid Native-VM Splicing and Complete 99-Hook Inventory

### 7.1 Entry Jump Table (`sub_140001005 .. sub_14000101e`) and Splicing Granularity

At the base of `.text` (`0x140001005..0x140001022`), six 5-byte relative jump thunks survive in plaintext x86-64, including `OEP` at `sub_14000100a`:

```asm
0x140001005: e9 c6 08 00 00       jmp sub_1400018d0   ; sha256_hmac_wrap thunk
0x14000100a: e9 41 00 00 00       jmp sub_140001050   ; OEP -> mainCRTStartup
0x14000100f: e9 fc 09 00 00       jmp sub_140001a10   ; random_bytes thunk
0x140001014: e9 27 0a 00 00       jmp sub_140001a40   ; sha256_hash thunk
0x140001019: e9 62 08 00 00       jmp sub_140001880   ; ct_memcmp thunk (called from sub_140001330)
0x14000101e: e9 fd 08 00 00       jmp sub_140001920   ; pbkdf2_sha256 thunk (called from sub_140001330)
```

Across `sub_140001050` through `sub_140001b5e`, Virbox spliced `99` 5-byte `e9 disp32` hooks into `.text@0x6000` while leaving short 3-to-15 byte islands of native x86-64 instructions untouched between hooks. For example, in `sub_1400017f0` (`strlen`), Hook `#74` (`0x1400017f0` -> `sub_1400a8eb8`, `VIP = 0x1400e3a68`) virtualizes `xor eax, eax; cmp byte ptr [rcx], 0; je 0x1400017ff`, native bytes at `0x1400017f6..0x1400017f8` execute `48 ff c0` (`inc rax`) natively, Hook `#75` (`0x1400017f9` -> `sub_14000b2e0`, `VIP = 0x1400e8480`) virtualizes `cmp byte ptr [rcx + rax], 0; jne 0x1400017f6`, and `0x1400017ff` executes `c3` (`ret`) natively.

### 7.2 Symbolic Stack Evaluation and `RFLAGS` Predicate Recovery

Lifting all `99` hooks into clean register-transfer IR required modeling the unified byte-granular stack symbolically (`SP_0 = 0x1000`, initial context registers `R15..RAX` at `0x1040..0x10b8`, `RFLAGS` at `0x1038`) and resolving three compiler idioms:
1. **Constant-folded stack and RIP addressing:** Expressions of the form `ADD_8(0x140001xxx, disp)` fold directly to global `.rdata` or `.idata` virtual addresses (`0x140003000..0x1400050c8`), while `ADD_8(RSP_0, disp)` or `ADD_8(RBP_0, disp)` recover local frame memory operands.
2. **Boolean algebra simplification:** `NAND_w(x, x)` reduces to `~x`, and De Morgan `NAND` chains fold back into standard `NOT` / `AND` / `OR` instructions.
3. **Bit-level `RFLAGS` condition recovery:** Every flag-producing opcode (`ADD_F_*`, `SUB_F_*`, `AND_F_*`, `OR_F_*`, `XOR_F_*`) pushes a synthetic `FLAGS(op, width, lhs, rhs)` token onto the 8-byte slot at `[SP]`. Before `VMEXIT_COND` (`op=103`) or `JNZ_REL32` (`op=102`), Virbox extracts specific architectural flag bits from slot `+0x38`:
   - **Carry Flag (`CF`, bit `0`):** Masked directly via `(RFLAGS_byte0 & 1)` after `SUB_F_8(rbx, limit)` or `SUB_F_8(1, rbp)` -> recovers unsigned `jb` (`rbx < limit` at `0x1400012d0`, `0x1400013e8`, `0x140001508`) and `jbe` (`rbp <= 1` via `1 < rbp` inversion at `0x14000126d`).
   - **Zero Flag (`ZF`, bit `6`):** Extracted via `SHR_2(RFLAGS_u16, 6) & 1` (inverted with `DUP_1; NAND_1` when testing `ZF == 0`) -> recovers `je` and `jne` across `21` string, byte, and pointer checks.
   - **Sign Flag (`SF`, bit `7`):** Extracted via `SHR_2(RFLAGS_u16, 7) & 1` after `AND_F_4(eax, eax)` on `NTSTATUS` return values from `bcrypt.dll` -> recovers `js` (`status < 0` at `0x140001aec`, `0x140001b0d`) and `jns` (`status >= 0` at `0x140001963`, `0x140001ab4`).

### 7.3 Complete 99-Hook `.text` Inventory (`#1 .. #99`)

Every 5-byte `e9` hook site discovered across `.text` (`0x140001050..0x140001b5e`), its owning IDA function, its `.text@0x6000` `VMENTER` stub, its entry `VIP` in `.data@0xdf000`, presence of the `op=115` guard prefix, block terminator, native exit target, and internal `VMEXIT_CALL` (`op=114`) targets are cataloged below without omission:

| # | Hook VA | Parent Function | `VMENTER` Stub | Entry `VIP` | `op=115` | Terminator | Exit / Taken Target | `VMEXIT_CALL` Targets |
|---|---|---|---|---|---|---|---|---|
| `1` | `0x140001050` | `sub_140001050` | `sub_1400a5aa8` | `0x1400e0650` | Yes | `VMEXIT_JMP` | `0x140001059` | `sub_140001330` |
| `2` | `0x140001059` | `sub_140001050` | `sub_140026c90` | `0x1400e8830` | No | `VMEXIT_JMP` | `0x140001061` | `ExitProcess` (`0x140005010`) |
| `3` | `0x140001070` | `sub_140001070` | `sub_14007b0a8` | `0x1400ec130` | Yes | `VMEXIT_COND` | `0x14000109c` | None |
| `4` | `0x140001096` | `sub_140001070` | `sub_1400a8900` | `0x1400e70b8` | No | `VMEXIT_COND` | `0x140001093` | None |
| `5` | `0x14000109c` | `sub_140001070` | `sub_14002bb98` | `0x1400e4af8` | No | `VMEXIT_JMP` | `0x1400010a7` | `GetStdHandle` (`0x140005028`) |
| `6` | `0x1400010a7` | `sub_140001070` | `sub_140083fc0` | `0x1400df240` | No | `VMEXIT_JMP` | `0x1400010c4` | `WriteFile` (`0x140005008`) |
| `7` | `0x1400010c4` | `sub_140001070` | `sub_140015538` | `0x1400e4ee0` | No | `VMEXIT_JMP` | `sub_140001250` | None (tail jump) |
| `8` | `0x140001100` | `sub_140001100` | `sub_1400671a8` | `0x1400ea6d0` | Yes | `VMEXIT_JMP` | `0x140001124` | `GetStdHandle` (`0x140005028`) |
| `9` | `0x140001124` | `sub_140001100` | `sub_14005cfa8` | `0x1400e75c8` | No | `VMEXIT_JMP` | `0x14000113d` | `GetConsoleMode` (`0x140005018`) |
| `10` | `0x14000113d` | `sub_140001100` | `sub_1400d9f18` | `0x1400ebc88` | No | `VMEXIT_COND` | `0x14000114f` | None |
| `11` | `0x140001149` | `sub_140001100` | `sub_1400be720` | `0x1400e6ff0` | No | `VMEXIT_COND` | `0x140001146` | None |
| `12` | `0x14000114f` | `sub_140001100` | `sub_140064190` | `0x1400e0fb0` | No | `VMEXIT_JMP` | `0x14000115a` | `GetStdHandle` (`0x140005028`) |
| `13` | `0x14000115a` | `sub_140001100` | `sub_140054950` | `0x1400ebbb8` | No | `VMEXIT_JMP` | `0x140001177` | `WriteFile` (`0x140005008`) |
| `14` | `0x140001177` | `sub_140001100` | `sub_14000d3a0` | `0x1400e8b88` | No | `VMEXIT_COND` | `0x1400011a6` | `SetConsoleMode` (`0x140005020`) |
| `15` | `0x14000118c` | `sub_140001100` | `sub_1400acaf0` | `0x1400e9468` | No | `VMEXIT_JMP` | `0x140001197` | `sub_140001250` |
| `16` | `0x140001197` | `sub_140001100` | `sub_14002cf48` | `0x1400e3d00` | No | `VMEXIT_JMP` | `0x1400011a4` | `SetConsoleMode` (`0x140005020`) |
| `17` | `0x1400011a6` | `sub_140001100` | `sub_1400d4c08` | `0x1400e1310` | No | `VMEXIT_JMP` | `0x1400011b1` | `sub_140001250` |
| `18` | `0x1400011b1` | `sub_140001100` | `sub_14000aeb0` | `0x1400df838` | No | `VMEXIT_JMP` | `0x1400011c0` | None |
| `19` | `0x1400011c3` | `sub_140001100` | `sub_1400d8398` | `0x1400e6ba8` | No | `VMEXIT_COND` | `0x1400011c0` | `GetStdHandle` (`0x140005028`) |
| `20` | `0x1400011d4` | `sub_140001100` | `sub_14002f9b8` | `0x1400df600` | No | `VMEXIT_JMP` | `0x1400011f1` | `WriteFile` (`0x140005008`) |
| `21` | `0x1400011f1` | `sub_140001100` | `sub_1400acd70` | `0x1400eaac8` | No | `VMEXIT_JMP` | `ret` (`M64[RSP + 0x58]`) | None |
| `22` | `0x140001250` | `sub_140001250` | `sub_140076b38` | `0x1400e54d8` | Yes | `VMEXIT_JMP` | `0x14000126d` | `GetStdHandle` (`0x140005028`) |
| `23` | `0x14000126d` | `sub_140001250` | `sub_14008b0b8` | `0x1400ebef0` | No | `VMEXIT_COND` | `0x1400012ea` | None |
| `24` | `0x140001290` | `sub_140001250` | `sub_140031050` | `0x1400e5918` | No | `VMEXIT_JMP` | `0x1400012ae` | `ReadFile` (`0x140005000`) |
| `25` | `0x1400012ae` | `sub_140001250` | `sub_14000e4a0` | `0x1400e8510` | No | `VMEXIT_COND` | `0x1400012d5` | None |
| `26` | `0x1400012d0` | `sub_140001250` | `sub_14008a750` | `0x1400e1418` | No | `VMEXIT_COND` | `0x140001290` | None |
| `27` | `0x1400012d5` | `sub_140001250` | `sub_140082548` | `0x1400e7348` | No | `VMEXIT_JMP` | `ret` (`M64[RSP + 0x58]`) | None |
| `28` | `0x1400012ea` | `sub_140001250` | `sub_1400c5228` | `0x1400e5a08` | No | `VMEXIT_JMP` | `ret` (`M64[RSP + 0x58]`) | None |
| `29` | `0x140001330` | `sub_140001330` | `sub_140006f58` | `0x1400e1630` | Yes | `VMEXIT_JMP` | `0x140001353` | None |
| `30` | `0x140001356` | `sub_140001330` | `sub_14000ec10` | `0x1400e0ee0` | No | `VMEXIT_COND` | `0x140001353` | `GetStdHandle` (`0x140005028`) |
| `31` | `0x140001367` | `sub_140001330` | `sub_1400d36d8` | `0x1400e6d20` | No | `VMEXIT_JMP` | `0x140001382` | `WriteFile` (`0x140005008`) |
| `32` | `0x140001382` | `sub_140001330` | `sub_140009b30` | `0x1400e4fb8` | No | `VMEXIT_JMP` | `0x14000138d` | `GetStdHandle` (`0x140005028`) |
| `33` | `0x14000138d` | `sub_140001330` | `sub_1400c45a8` | `0x1400eb720` | No | `VMEXIT_JMP` | `0x1400013a0` | None |
| `34` | `0x1400013a0` | `sub_140001330` | `sub_140087640` | `0x1400e0580` | No | `VMEXIT_JMP` | `0x1400013c2` | `ReadFile` (`0x140005000`) |
| `35` | `0x1400013c2` | `sub_140001330` | `sub_1400be6d8` | `0x1400e64f8` | No | `VMEXIT_COND` | `0x1400013ee` | None |
| `36` | `0x1400013e8` | `sub_140001330` | `sub_140027850` | `0x1400e3790` | No | `VMEXIT_COND` | `0x1400013a0` | None |
| `37` | `0x1400013ee` | `sub_140001330` | `sub_1400c73e0` | `0x1400e69b0` | No | `VMEXIT_COND` | `0x140001415` | None |
| `38` | `0x14000140a` | `sub_140001330` | `sub_140028498` | `0x1400e2d20` | No | `VMEXIT_COND` | `0x140001407` | None |
| `39` | `0x140001415` | `sub_140001330` | `sub_1400bea48` | `0x1400e8660` | No | `VMEXIT_JMP` | `0x140001438` | `GetStdHandle` (`0x140005028`) |
| `40` | `0x140001438` | `sub_140001330` | `sub_14000ff38` | `0x1400e07d8` | No | `VMEXIT_JMP` | `0x140001452` | `GetConsoleMode` (`0x140005018`) |
| `41` | `0x140001452` | `sub_140001330` | `sub_1400a6e38` | `0x1400e2338` | No | `VMEXIT_JMP` | `0x140001460` | None |
| `42` | `0x140001463` | `sub_140001330` | `sub_14005f1d0` | `0x1400e60d8` | No | `VMEXIT_COND` | `0x140001460` | `GetStdHandle` (`0x140005028`) |
| `43` | `0x140001474` | `sub_140001330` | `sub_140018730` | `0x1400e5190` | No | `VMEXIT_JMP` | `0x14000148f` | `WriteFile` (`0x140005008`) |
| `44` | `0x14000148f` | `sub_140001330` | `sub_1400d0b58` | `0x1400e7d00` | No | `VMEXIT_COND` | `0x1400014a6` | `SetConsoleMode` (`0x140005020`) |
| `45` | `0x1400014a6` | `sub_140001330` | `sub_14002cf78` | `0x1400e9260` | No | `VMEXIT_JMP` | `0x1400014b1` | `GetStdHandle` (`0x140005028`) |
| `46` | `0x1400014b1` | `sub_140001330` | `sub_14005b000` | `0x1400e2180` | No | `VMEXIT_JMP` | `0x1400014c0` | None |
| `47` | `0x1400014c0` | `sub_140001330` | `sub_140069bb8` | `0x1400df310` | No | `VMEXIT_JMP` | `0x1400014e2` | `ReadFile` (`0x140005000`) |
| `48` | `0x1400014e2` | `sub_140001330` | `sub_140012c80` | `0x1400e4638` | No | `VMEXIT_COND` | `0x140001511` | None |
| `49` | `0x140001508` | `sub_140001330` | `sub_140090028` | `0x1400e01f0` | No | `VMEXIT_COND` | `0x1400014c0` | None |
| `50` | `0x140001511` | `sub_140001330` | `sub_1400bb600` | `0x1400e1ae0` | No | `VMEXIT_COND` | `0x14000153a` | `SetConsoleMode` (`0x140005020`) |
| `51` | `0x14000153a` | `sub_140001330` | `sub_1400b16b0` | `0x1400ebdd0` | No | `VMEXIT_JMP` | `0x140001550` | None |
| `52` | `0x140001553` | `sub_140001330` | `sub_1400c30a8` | `0x1400e1fb0` | No | `VMEXIT_COND` | `0x140001550` | `GetStdHandle` (`0x140005028`) |
| `53` | `0x140001564` | `sub_140001330` | `sub_140018700` | `0x1400df020` | No | `VMEXIT_JMP` | `0x14000157f` | `WriteFile` (`0x140005008`) |
| `54` | `0x14000157f` | `sub_140001330` | `sub_1400207d8` | `0x1400e6020` | No | `VMEXIT_COND` | `0x14000159e` | None |
| `55` | `0x140001593` | `sub_140001330` | `sub_1400747e8` | `0x1400e61a8` | No | `VMEXIT_COND` | `0x140001590` | None |
| `56` | `0x14000159e` | `sub_140001330` | `sub_1400c1fe8` | `0x1400e2a60` | No | `VMEXIT_JMP` | `0x1400015b0` | None |
| `57` | `0x1400015b0` | `sub_140001330` | `sub_14000c808` | `0x1400e1f08` | No | `VMEXIT_COND` | `0x1400015c4` | None |
| `58` | `0x1400015bf` | `sub_140001330` | `sub_140081400` | `0x1400dfb30` | No | `VMEXIT_COND` | `0x1400015b0` | None |
| `59` | `0x1400015c4` | `sub_140001330` | `sub_14000c6e8` | `0x1400eb890` | No | `VMEXIT_COND` | `0x140001675` | None |
| `60` | `0x1400015d5` | `sub_140001330` | `sub_140016fc0` | `0x1400e57c8` | No | `VMEXIT_COND` | `0x1400015d2` | `sub_14000101e` (`pbkdf2_sha256`) |
| `61` | `0x14000160d` | `sub_140001330` | `sub_14000bda8` | `0x1400e38c0` | No | `VMEXIT_COND` | `0x140001675` | `sub_140001019` (`ct_memcmp`) |
| `62` | `0x140001628` | `sub_140001330` | `sub_140033338` | `0x1400e23c0` | No | `VMEXIT_COND` | `0x140001675` | None |
| `63` | `0x140001639` | `sub_140001330` | `sub_1400bdc00` | `0x1400ebad8` | No | `VMEXIT_COND` | `0x140001636` | `GetStdHandle` (`0x140005028`) |
| `64` | `0x14000164a` | `sub_140001330` | `sub_1400c66e0` | `0x1400df770` | No | `VMEXIT_JMP` | `0x140001665` | `WriteFile` (`0x140005008`) |
| `65` | `0x140001665` | `sub_140001330` | `sub_140020a38` | `0x1400e2730` | No | `VMEXIT_JMP` | `ret` (`M64[RSP + 0x1d8]`) | None |
| `66` | `0x140001675` | `sub_140001330` | `sub_140055948` | `0x1400e0cb0` | No | `VMEXIT_JMP` | `0x140001680` | None |
| `67` | `0x140001683` | `sub_140001330` | `sub_140080f10` | `0x1400dff10` | No | `VMEXIT_COND` | `0x140001680` | None |
| `68` | `0x140001689` | `sub_140001330` | `sub_140069680` | `0x1400e04c0` | No | `VMEXIT_JMP` | `0x140001694` | `GetStdHandle` (`0x140005028`) |
| `69` | `0x140001694` | `sub_140001330` | `sub_140074f38` | `0x1400e5b08` | No | `VMEXIT_JMP` | `0x1400016af` | `WriteFile` (`0x140005008`) |
| `70` | `0x1400016af` | `sub_140001330` | `sub_140085d10` | `0x1400e18a0` | No | `VMEXIT_JMP` | `ret` (`M64[RSP + 0x1d8]`) | None |
| `71` | `0x1400017b0` | `sub_1400017b0` | `sub_1400582c0` | `0x1400eb678` | Yes | `VMEXIT_COND` | `0x1400017d3` | None |
| `72` | `0x1400017c0` | `sub_1400017b0` | `sub_1400813d0` | `0x1400e7730` | No | `VMEXIT_COND` | `0x1400017d3` | None |
| `73` | `0x1400017d3` | `sub_1400017b0` | `sub_1400aa870` | `0x1400e2c40` | No | `VMEXIT_JMP` | `ret` (`M64[RSP]`) | None |
| `74` | `0x1400017f0` | `sub_1400017f0` | `sub_1400a8eb8` | `0x1400e3a68` | Yes | `VMEXIT_COND` | `0x1400017ff` | None |
| `75` | `0x1400017f9` | `sub_1400017f0` | `sub_14000b2e0` | `0x1400e8480` | No | `VMEXIT_COND` | `0x1400017f6` | None |
| `76` | `0x140001810` | `sub_140001810` | `sub_140006fb8` | `0x1400e3f60` | Yes | `VMEXIT_COND` | `0x14000182c` | None |
| `77` | `0x140001826` | `sub_140001810` | `sub_140087dd8` | `0x1400e3610` | No | `VMEXIT_COND` | `0x140001823` | None |
| `78` | `0x14000182c` | `sub_140001810` | `sub_1400ba8e8` | `0x1400e3820` | No | `VMEXIT_JMP` | `0x140001837` | `GetStdHandle` (`0x140005028`) |
| `79` | `0x140001837` | `sub_140001810` | `sub_1400522d8` | `0x1400e0e08` | No | `VMEXIT_JMP` | `0x140001854` | `WriteFile` (`0x140005008`) |
| `80` | `0x140001854` | `sub_140001810` | `sub_14000b310` | `0x1400e7680` | No | `VMEXIT_JMP` | `ret` (`M64[RSP + 0x38]`) | None |
| `81` | `0x140001880` | `sub_140001880` | `sub_14002c248` | `0x1400e8168` | Yes | `JNZ_REL32` + `VMEXIT_JMP` | `ret` (`M64[RSP]`) | None |
| `82` | `0x1400018d0` | `sub_1400018d0` | `sub_140077530` | `0x1400e3b08` | Yes | `VMEXIT_JMP` | `0x1400018ff` | `sub_140001a80` |
| `83` | `0x1400018ff` | `sub_1400018d0` | `sub_1400601c0` | `0x1400df0e8` | No | `VMEXIT_JMP` | `ret` (`M64[RSP + 0x48]`) | None |
| `84` | `0x140001920` | `sub_140001920` | `sub_1400c3e20` | `0x1400e3018` | Yes | `VMEXIT_JMP` | `0x140001963` | `sub_140001bb9` (`BCryptOpenAlgorithmProvider`) |
| `85` | `0x140001963` | `sub_140001920` | `sub_140027160` | `0x1400eb938` | No | `JNZ_REL32` + `VMEXIT_JMP` | `0x1400019ae` / `0x1400019c3` | `sub_140001be3` (`BCryptDeriveKeyPBKDF2`) |
| `86` | `0x1400019ae` | `sub_140001920` | `sub_140014df0` | `0x1400e0908` | No | `VMEXIT_JMP` | `0x1400019bc` | `sub_140001bbf` (`BCryptCloseAlgorithmProvider`) |
| `87` | `0x1400019c3` | `sub_140001920` | `sub_140056c20` | `0x1400e2ae8` | No | `VMEXIT_JMP` | `ret` (`M64[RSP + 0x68]`) | None |
| `88` | `0x140001a10` | `sub_140001a10` | `sub_140018438` | `0x1400e36c0` | Yes | `VMEXIT_JMP` | `0x140001a27` | `sub_140001bdd` (`BCryptGenRandom`) |
| `89` | `0x140001a2c` | `sub_140001a10` | `sub_1400212a0` | `0x1400e6c80` | No | `VMEXIT_JMP` | `ret` (`M64[RSP + 0x28]`) | None |
| `90` | `0x140001a40` | `sub_140001a40` | `sub_140052668` | `0x1400e9978` | Yes | `VMEXIT_JMP` | `0x140001a67` | `sub_140001a80` |
| `91` | `0x140001a67` | `sub_140001a40` | `sub_14002c150` | `0x1400df6e8` | No | `VMEXIT_JMP` | `ret` (`M64[RSP + 0x48]`) | None |
| `92` | `0x140001a80` | `sub_140001a80` | `sub_140060a70` | `0x1400e9510` | Yes | `VMEXIT_JMP` | `0x140001ab4` | `sub_140001bb9` (`BCryptOpenAlgorithmProvider`) |
| `93` | `0x140001ab4` | `sub_140001a80` | `sub_1400130b0` | `0x1400e77f0` | No | `JNZ_REL32` + `VMEXIT_JMP` | `0x140001aec` / `0x140001b4c` | `sub_140001bc5` (`BCryptCreateHash`) |
| `94` | `0x140001aec` | `sub_140001a80` | `sub_14001bdd8` | `0x1400e9668` | No | `VMEXIT_COND` | `0x140001b40` | `sub_140001bcb` (`BCryptHashData`) |
| `95` | `0x140001b0d` | `sub_140001a80` | `sub_1400c08c8` | `0x1400ea878` | No | `VMEXIT_COND` | `0x140001b36` | `sub_140001bd1` (`BCryptFinishHash`) |
| `96` | `0x140001b2c` | `sub_140001a80` | `sub_140079d78` | `0x1400e6478` | No | `VMEXIT_JMP` | `0x140001b33` | None |
| `97` | `0x140001b36` | `sub_140001a80` | `sub_140056580` | `0x1400e7458` | No | `VMEXIT_JMP` | `0x140001b40` | `sub_140001bd7` (`BCryptDestroyHash`) |
| `98` | `0x140001b40` | `sub_140001a80` | `sub_1400a67d0` | `0x1400e8e00` | No | `VMEXIT_JMP` | `0x140001b4c` | `sub_140001bbf` (`BCryptCloseAlgorithmProvider`) |
| `99` | `0x140001b4c` | `sub_140001a80` | `sub_1400551b8` | `0x1400e3c18` | No | `VMEXIT_JMP` | `ret` (`M64[RSP + 0x58]`) | None |

---

## 8. Recovered `.rdata` Constants, Cryptographic Material, and `.pdata` Directory

### 8.1 Plaintext `.rdata` Layout (`0x140003000 .. 0x1400036dd`) and PBKDF2 Credential Proof

Dumping `.rdata` (`0x140003000..0x1400036dd`) from the unpacked image at `OEP` exposes all embedded authentication literals, cryptographic parameters, and x64 unwind descriptors:

| Virtual Address | RVA | Size (Bytes) | Data Type | Exact Recovered Bytes / String |
|---|---|---|---|---|
| `0x140003000` | `0x3000` | `6` | ASCII string | `"admin\0"` |
| `0x140003008` | `0x3008` | `16` | Binary salt | `e4 ea cc b0 19 8d 5f f0 f1 58 3d 9c 5b d5 82 b6` |
| `0x140003018` | `0x3018` | `32` | PBKDF2-SHA256 digest | `e4 2d 8f d7 1a 2b 34 28 46 81 97 b1 e8 4d 25 e3 39 7e 70 4f ba ef ac 6d cc fc e6 69 f1 36 9d d7` |
| `0x140003044` | `0x3044` | `2` | ASCII string | `"\n\0"` |
| `0x140003048` | `0x3048` | `11` | ASCII string | `"Username: \0"` |
| `0x140003058` | `0x3058` | `17` | ASCII string | `"Empty username.\n\0"` |
| `0x140003070` | `0x3070` | `11` | ASCII string | `"Password: \0"` |
| `0x140003080` | `0x3080` | `17` | ASCII string | `"Empty password.\n\0"` |
| `0x140003098` | `0x3098` | `31` | ASCII string | `"Invalid username or password.\n\0"` |
| `0x1400030c0` | `0x30c0` | `17` | ASCII string | `"Access granted.\n\0"` |
| `0x1400030d8` | `0x30d8` | `14` | UTF-16LE string | `L"SHA256\0"` |
| `0x1400033a8` | `0x33a8` | `312` | `UNWIND_INFO[16]` | `16` x64 unwind structures (`0x1400033a8..0x1400034df`) |

Inside `sub_140001330` (`0x14000160c..0x140001657`), once the entered username matches `"admin"`, the password buffer (`[rbp - 0x60]`) is hashed via `PBKDF2-HMAC-SHA256` with `salt = 0x140003008` (`16` bytes), `iterations = 0x1d4c0` (`120,000`), and `dkLen = 0x20` (`32` bytes). Evaluating `PBKDF2-HMAC-SHA256("admin123", e4eaccb0198d5ff0f1583d9c5bd582b6, 120000, 32)` yields `e42d8fd71a2b3428468197b1e84d25e3397e704fbaefac6dccfce669f1369dd7`, matching `[0x140003018]` byte-for-byte.

### 8.2 Complete 16-Entry `.pdata` Exception Directory (`0x140004000 .. 0x1400040bf`)

Although the packed PE header zeroed out Data Directory `#3` (`IMAGE_DIRECTORY_ENTRY_EXCEPTION`), the unpacked `.pdata` section at `0x140004000` preserves all `16` original `RUNTIME_FUNCTION` records (`192` bytes total), including chained unwind info (`UNW_FLAG_CHAININFO = 4`) for `sub_140001250` and `sub_140001330`. Note that leaf functions `sub_1400017b0`, `sub_1400017f0`, and `sub_140001880` neither allocate stack space nor modify non-volatile registers, so per the Windows x64 ABI they require no `.pdata` entry:

| Entry | `.pdata` RVA | `BeginAddress` | `EndAddress` | `UnwindInfo` RVA | Version | Flags | Prolog Size | Unwind Codes |
|---|---|---|---|---|---|---|---|---|
| `0` | `0x4000` | `0x1050` (`sub_140001050`) | `0x1062` | `0x348c` | `1` | `0x0` | `0x04` | `1` (`UWOP_ALLOC_SMALL 0x28`) |
| `1` | `0x400c` | `0x1070` (`sub_140001070`) | `0x10e3` | `0x33f8` | `1` | `0x0` | `0x14` | `8` |
| `2` | `0x4018` | `0x1100` (`sub_140001100`) | `0x1202` | `0x3410` | `1` | `0x0` | `0x10` | `8` |
| `3` | `0x4024` | `0x1250` (`sub_140001250`) | `0x127c` | `0x33b8` | `1` | `0x0` | `0x0c` | `6` |
| `4` | `0x4030` | `0x127c` (body of `sub_140001250`) | `0x12ea` | `0x33cc` | `1` | `0x4` (`CHAININFO`) | `0x05` | `2` (`SAVE_NONVOL rbx`) |
| `5` | `0x403c` | `0x12ea` (tail of `sub_140001250`) | `0x12fa` | `0x33e4` | `1` | `0x4` (`CHAININFO`) | `0x00` | `0` |
| `6` | `0x4048` | `0x1330` (`sub_140001330`) | `0x1415` | `0x3428` | `1` | `0x0` | `0x16` | `7` |
| `7` | `0x4054` | `0x1415` (body of `sub_140001330`) | `0x152b` | `0x3440` | `1` | `0x4` (`CHAININFO`) | `0x1d` | `6` (`SAVE_NONVOL r12/r14/r15`) |
| `8` | `0x4060` | `0x152b` (body of `sub_140001330`) | `0x1550` | `0x3460` | `1` | `0x4` (`CHAININFO`) | `0x00` | `2` |
| `9` | `0x406c` | `0x1550` (tail of `sub_140001330`) | `0x16c2` | `0x3478` | `1` | `0x4` (`CHAININFO`) | `0x00` | `0` |
| `10` | `0x4078` | `0x1810` (`sub_140001810`) | `0x185f` | `0x33a8` | `1` | `0x0` | `0x0a` | `4` |
| `11` | `0x4084` | `0x18d0` (`sub_1400018d0`) | `0x1904` | `0x34a4` | `1` | `0x0` | `0x04` | `1` (`UWOP_ALLOC_SMALL 0x48`) |
| `12` | `0x4090` | `0x1920` (`sub_140001920`) | `0x19db` | `0x34ac` | `1` | `0x0` | `0x14` | `8` |
| `13` | `0x409c` | `0x1a10` (`sub_140001a10`) | `0x1a31` | `0x3494` | `1` | `0x0` | `0x04` | `1` (`UWOP_ALLOC_SMALL 0x28`) |
| `14` | `0x40a8` | `0x1a40` (`sub_140001a40`) | `0x1a6c` | `0x349c` | `1` | `0x0` | `0x04` | `1` (`UWOP_ALLOC_SMALL 0x48`) |
| `15` | `0x40b4` | `0x1a80` (`sub_140001a80`) | `0x1b5e` | `0x34c4` | `1` | `0x0` | `0x0f` | `6` |

Inspecting `.pdata` entries `#4` (`0x127c`) and `#7` (`0x1415`) directly confirmed late non-volatile register saves (`rbx` saved at `[rsp + 0x70]` inside `sub_140001250`, and `r12`, `r14`, `r15` saved at `[rsp + 0x1f8]`, `[rsp + 0x1a8]`, `[rsp + 0x1a0]` on the non-empty username path of `sub_140001330`), cross-checking our symbolic stack lifter's recovered prologue/epilogue stores.

---

## 9. Full Devirtualization and Reconstructed Functions (`sub_140001050 .. sub_140001a80`)

### 9.1 Two-Pass x86-64 Lowering Pipeline and Complete 14-Function Summary

Each of the `14` protected functions was reconstructed from the merged native-plus-lifted-VM control-flow graph using a deterministic two-pass x86-64 assembler:
- **Pass 1 (Label layout and instruction sizing):** Emits exact x86-64 encodings for register/stack moves, RIP-relative `lea` global references (`disp32 = target_va - next_rip`), direct `call rel32` instructions targeting internal functions or `.text` IAT thunks (`sub_140001b95..sub_140001be3`), and `6`-byte near conditional (`0f 8x rel32`) / `5`-byte near unconditional (`e9 rel32`) branches to compute exact instruction addresses.
- **Pass 2 (Displacement resolution and budget verification):** Patches all branch and RIP-relative displacements, verifies that every function fits strictly inside its original RVA slot `[fn_rva, limit_rva)` with zero overlap into adjacent functions or entry/IAT thunks, and pads unused trailing bytes up to `limit_rva` with `0xcc` (`int3`).

| IDA Function | Entry Thunk | RVA Span | Slot Budget | Emitted Bytes | Emitted Insns | Hook Sites Removed |Recovered Role and Callees |
|---|---|---|---|---|---|---|---|
| `sub_140001050` | `sub_14000100a` | `0x1050 .. 0x1062` | `18` B | `17` B | `5` | `2` (`#1..#2`) | `mainCRTStartup`: calls `sub_140001330`, `ExitProcess` (`sub_140001ba7`) |
| `sub_140001070` | None | `0x1070 .. 0x1100` | `144` B | `122` B | `30` | `5` (`#3..#7`) | `prompt_and_read`: calls `GetStdHandle`, `WriteFile`, tail-jumps `sub_140001250` |
| `sub_140001100` | None | `0x1100 .. 0x1250` | `336` B | `264` B | `69` | `14` (`#8..#21`) | `prompt_and_read_no_echo`: toggles console echo, calls `sub_140001250` |
| `sub_140001250` | None | `0x1250 .. 0x1330` | `224` B | `175` B | `48` | `7` (`#22..#28`) | `read_line`: byte-by-byte `ReadFile` loop stripping `\r` and stopping at `\n` |
| `sub_140001330` | None | `0x1330 .. 0x17b0` | `1,152` B | `1,012` B | `214` | `42` (`#29..#70`) | `main`: full interactive login, calls `sub_14000101e` (`pbkdf2`) and `sub_140001019` (`ct_memcmp`) |
| `sub_1400017b0` | None | `0x17b0 .. 0x17f0` | `64` B | `53` B | `16` | `3` (`#71..#73`) | `strcmp_eq`: leaf ASCII equality comparison returning `1` or `0` |
| `sub_1400017f0` | None | `0x17f0 .. 0x1810` | `32` B | `25` B | `7` | `2` (`#74..#75`) | `strlen`: leaf NUL-terminated string length |
| `sub_140001810` | None | `0x1810 .. 0x1880` | `112` B | `86` B | `22` | `5` (`#76..#80`) | `write_cstr`: writes NUL-terminated string to `STD_OUTPUT_HANDLE` |
| `sub_140001880` | `sub_140001019` | `0x1880 .. 0x18d0` | `80` B | `67` B | `19` | `1` (`#81`, full VM) | `ct_memcmp`: constant-time `len`-byte buffer equality check |
| `sub_1400018d0` | `sub_140001005` | `0x18d0 .. 0x1920` | `80` B | `52` B | `12` | `2` (`#82..#83`) | `hmac_sha256`: wrapper forwarding `dwFlags = 8` to `sub_140001a80` |
| `sub_140001920` | `sub_14000101e` | `0x1920 .. 0x1a10` | `240` B | `194` B | `45` | `4` (`#84..#87`) | `pbkdf2_sha256`: `BCryptOpenAlgorithmProvider` + `BCryptDeriveKeyPBKDF2` |
| `sub_140001a10` | `sub_14000100f` | `0x1a10 .. 0x1a40` | `48` B | `33` B | `10` | `2` (`#88..#89`) | `random_bytes`: `BCryptGenRandom` with `BCRYPT_USE_SYSTEM_PREFERRED_RNG` (`2`) |
| `sub_140001a40` | `sub_140001014` | `0x1a40 .. 0x1a80` | `64` B | `44` B | `11` | `2` (`#90..#91`) | `sha256_hash`: wrapper forwarding `dwFlags = 0` to `sub_140001a80` |
| `sub_140001a80` | None | `0x1a80 .. 0x1b95` | `277` B | `231` B | `54` | `8` (`#92..#99`) | `bcrypt_hash_helper`: full `BCryptCreateHash` / `HashData` / `FinishHash` pipeline |

Across all `14` functions, total emitted code is `2,375` bytes (`562` instructions) inside `2,871` bytes of original function slots (`0` overflows, `0` trampolines outside `.text`). Every reconstructed function is documented below with its exact emitted machine code in `loginvirbox_devirt.exe` and its corresponding C representation.

### 9.2 Entry Point and Console I/O Routines (`sub_140001050`, `sub_140001070`, `sub_140001100`, `sub_140001250`, `sub_140001810`)

#### `sub_140001050` (`mainCRTStartup`, `17` bytes)

```asm
0x140001050: 48 83 ec 28          sub  rsp, 0x28
0x140001054: e8 d7 02 00 00       call sub_140001330
0x140001059: 89 c1                mov  ecx, eax
0x14000105b: e8 47 0b 00 00       call sub_140001ba7          ; ExitProcess
0x140001060: cc                   int3
```

```c
__declspec(noreturn) void sub_140001050(void)
{
    ExitProcess((UINT)sub_140001330());
}
```

#### `sub_140001070` (`prompt_and_read`, `122` bytes)

```asm
0x140001070: 48 89 5c 24 10       mov  qword ptr [rsp + 0x10], rbx
0x140001075: 48 89 6c 24 18       mov  qword ptr [rsp + 0x18], rbp
0x14000107a: 48 89 74 24 20       mov  qword ptr [rsp + 0x20], rsi
0x14000107f: 57                   push rdi
0x140001080: 48 83 ec 30          sub  rsp, 0x30
0x140001084: 48 89 cf             mov  rdi, rcx
0x140001087: 4c 89 c6             mov  rsi, r8
0x14000108a: 48 89 d5             mov  rbp, rdx
0x14000108d: 31 db                xor  ebx, ebx
0x14000108f: 80 39 00             cmp  byte ptr [rcx], 0
0x140001092: 0f 84 0d 00 00 00    je   0x1400010a5
0x140001098: 48 ff c3             inc  rbx
0x14000109b: 80 3c 19 00          cmp  byte ptr [rcx + rbx], 0
0x14000109f: 0f 85 f3 ff ff ff    jne  0x140001098
0x1400010a5: b9 f5 ff ff ff       mov  ecx, 0xfffffff5        ; STD_OUTPUT_HANDLE (-11)
0x1400010aa: e8 e6 0a 00 00       call sub_140001b95          ; GetStdHandle
0x1400010af: 48 c7 44 24 20 00 00 00 00  mov qword ptr [rsp + 0x20], 0
0x1400010b8: 4c 8d 4c 24 40       lea  r9, [rsp + 0x40]
0x1400010bd: 41 89 d8             mov  r8d, ebx
0x1400010c0: 48 89 fa             mov  rdx, rdi
0x1400010c3: 48 89 c1             mov  rcx, rax
0x1400010c6: e8 d6 0a 00 00       call sub_140001ba1          ; WriteFile
0x1400010cb: 48 89 f2             mov  rdx, rsi
0x1400010ce: 48 89 e9             mov  rcx, rbp
0x1400010d1: 48 8b 5c 24 48       mov  rbx, qword ptr [rsp + 0x48]
0x1400010d6: 48 8b 6c 24 50       mov  rbp, qword ptr [rsp + 0x50]
0x1400010db: 48 8b 74 24 58       mov  rsi, qword ptr [rsp + 0x58]
0x1400010e0: 48 83 c4 30          add  rsp, 0x30
0x1400010e4: 5f                   pop  rdi
0x1400010e5: e9 66 01 00 00       jmp  sub_140001250
```

```c
void sub_140001070(const char *prompt, char *buf, size_t cap)
{
    DWORD written = 0;
    size_t len = 0;
    while (prompt[len] != '\0')
        ++len;
    WriteFile(GetStdHandle(STD_OUTPUT_HANDLE), prompt, (DWORD)len, &written, NULL);
    sub_140001250(buf, cap);
}
```

#### `sub_140001100` (`prompt_and_read_no_echo`, `264` bytes)

```asm
0x140001100: 48 89 5c 24 10       mov  qword ptr [rsp + 0x10], rbx
0x140001105: 55                   push rbp
0x140001106: 56                   push rsi
0x140001107: 57                   push rdi
0x140001108: 41 56                push r14
0x14000110a: 41 57                push r15
0x14000110c: 48 83 ec 30          sub  rsp, 0x30
0x140001110: 48 89 cf             mov  rdi, rcx
0x140001113: 4c 89 c6             mov  rsi, r8
0x140001116: 48 89 d5             mov  rbp, rdx
0x140001119: b9 f6 ff ff ff       mov  ecx, 0xfffffff6        ; STD_INPUT_HANDLE (-10)
0x14000111e: e8 72 0a 00 00       call sub_140001b95          ; GetStdHandle
0x140001123: c7 44 24 60 00 00 00 00  mov dword ptr [rsp + 0x60], 0
0x14000112b: 48 8d 54 24 60       lea  rdx, [rsp + 0x60]
0x140001130: 49 89 c6             mov  r14, rax
0x140001133: 48 89 c1             mov  rcx, rax
0x140001136: e8 72 0a 00 00       call sub_140001bad          ; GetConsoleMode
0x14000113b: 41 89 c7             mov  r15d, eax
0x14000113e: 31 db                xor  ebx, ebx
0x140001140: 80 3f 00             cmp  byte ptr [rdi], 0
0x140001143: 0f 84 0d 00 00 00    je   0x140001156
0x140001149: 48 ff c3             inc  rbx
0x14000114c: 80 3c 1f 00          cmp  byte ptr [rdi + rbx], 0
0x140001150: 0f 85 f3 ff ff ff    jne  0x140001149
0x140001156: b9 f5 ff ff ff       mov  ecx, 0xfffffff5        ; STD_OUTPUT_HANDLE (-11)
0x14000115b: e8 35 0a 00 00       call sub_140001b95          ; GetStdHandle
0x140001160: 48 c7 44 24 20 00 00 00 00  mov qword ptr [rsp + 0x20], 0
0x140001169: 4c 8d 4c 24 78       lea  r9, [rsp + 0x78]
0x14000116e: 41 89 d8             mov  r8d, ebx
0x140001171: 48 89 fa             mov  rdx, rdi
0x140001174: 48 89 c1             mov  rcx, rax
0x140001177: e8 25 0a 00 00       call sub_140001ba1          ; WriteFile
0x14000117c: 45 85 ff             test r15d, r15d
0x14000117f: 0f 84 2b 00 00 00    je   0x1400011b0
0x140001185: 8b 54 24 60          mov  edx, dword ptr [rsp + 0x60]
0x140001189: 83 e2 fb             and  edx, 0xfffffffb        ; ~ENABLE_ECHO_INPUT (~4)
0x14000118c: 4c 89 f1             mov  rcx, r14
0x14000118f: e8 1f 0a 00 00       call sub_140001bb3          ; SetConsoleMode
0x140001194: 48 89 f2             mov  rdx, rsi
0x140001197: 48 89 e9             mov  rcx, rbp
0x14000119a: e8 b1 00 00 00       call sub_140001250
0x14000119f: 8b 54 24 60          mov  edx, dword ptr [rsp + 0x60]
0x1400011a3: 4c 89 f1             mov  rcx, r14
0x1400011a6: e8 08 0a 00 00       call sub_140001bb3          ; SetConsoleMode (restore)
0x1400011ab: e9 0b 00 00 00       jmp  0x1400011bb
0x1400011b0: 48 89 f2             mov  rdx, rsi
0x1400011b3: 48 89 e9             mov  rcx, rbp
0x1400011b6: e8 95 00 00 00       call sub_140001250
0x1400011bb: 31 db                xor  ebx, ebx
0x1400011bd: 48 8d 3d 80 1e 00 00 lea  rdi, [rip + 0x1e80]    ; 0x140003044 "\n"
0x1400011c4: 48 ff c3             inc  rbx
0x1400011c7: 80 3c 1f 00          cmp  byte ptr [rdi + rbx], 0
0x1400011cb: 0f 85 f3 ff ff ff    jne  0x1400011c4
0x1400011d1: b9 f5 ff ff ff       mov  ecx, 0xfffffff5
0x1400011d6: e8 ba 09 00 00       call sub_140001b95          ; GetStdHandle
0x1400011db: 48 c7 44 24 20 00 00 00 00  mov qword ptr [rsp + 0x20], 0
0x1400011e4: 4c 8d 4c 24 78       lea  r9, [rsp + 0x78]
0x1400011e9: 41 89 d8             mov  r8d, ebx
0x1400011ec: 48 89 fa             mov  rdx, rdi
0x1400011ef: 48 89 c1             mov  rcx, rax
0x1400011f2: e8 aa 09 00 00       call sub_140001ba1          ; WriteFile
0x1400011f7: 48 8b 5c 24 68       mov  rbx, qword ptr [rsp + 0x68]
0x1400011fc: 48 83 c4 30          add  rsp, 0x30
0x140001200: 41 5f                pop  r15
0x140001202: 41 5e                pop  r14
0x140001204: 5f                   pop  rdi
0x140001205: 5e                   pop  rsi
0x140001206: 5d                   pop  rbp
0x140001207: c3                   ret
```

```c
void sub_140001100(const char *prompt, char *buf, size_t cap)
{
    HANDLE hIn = GetStdHandle(STD_INPUT_HANDLE);
    DWORD mode = 0, written = 0;
    BOOL hasConsole = GetConsoleMode(hIn, &mode);
    size_t len = 0;
    while (prompt[len] != '\0')
        ++len;
    WriteFile(GetStdHandle(STD_OUTPUT_HANDLE), prompt, (DWORD)len, &written, NULL);
    if (hasConsole) {
        SetConsoleMode(hIn, mode & ~ENABLE_ECHO_INPUT);
        sub_140001250(buf, cap);
        SetConsoleMode(hIn, mode);
    } else {
        sub_140001250(buf, cap);
    }
    WriteFile(GetStdHandle(STD_OUTPUT_HANDLE), "\n", 1, &written, NULL);
}
```

#### `sub_140001250` (`read_line`, `175` bytes)

```asm
0x140001250: 55                   push rbp
0x140001251: 56                   push rsi
0x140001252: 57                   push rdi
0x140001253: 41 56                push r14
0x140001255: 41 57                push r15
0x140001257: 48 83 ec 30          sub  rsp, 0x30
0x14000125b: 48 89 ce             mov  rsi, rcx
0x14000125e: 48 89 d5             mov  rbp, rdx
0x140001261: b9 f6 ff ff ff       mov  ecx, 0xfffffff6        ; STD_INPUT_HANDLE (-10)
0x140001266: e8 2a 09 00 00       call sub_140001b95          ; GetStdHandle
0x14000126b: 45 31 ff             xor  r15d, r15d
0x14000126e: 49 89 c6             mov  r14, rax
0x140001271: 31 ff                xor  edi, edi
0x140001273: 48 83 fd 01          cmp  rbp, 1
0x140001277: 0f 86 72 00 00 00    jbe  0x1400012ef
0x14000127d: 48 89 5c 24 70       mov  qword ptr [rsp + 0x70], rbx
0x140001282: bb 01 00 00 00       mov  ebx, 1
0x140001287: 4c 89 7c 24 20       mov  qword ptr [rsp + 0x20], r15
0x14000128c: 4c 8d 4c 24 68       lea  r9, [rsp + 0x68]
0x140001291: 41 b8 01 00 00 00    mov  r8d, 1
0x140001297: 48 8d 54 24 60       lea  rdx, [rsp + 0x60]
0x14000129c: 4c 89 f1             mov  rcx, r14
0x14000129f: e8 f7 08 00 00       call sub_140001b9b          ; ReadFile
0x1400012a4: 85 c0                test eax, eax
0x1400012a6: 0f 84 35 00 00 00    je   0x1400012e1
0x1400012ac: 83 7c 24 68 01       cmp  dword ptr [rsp + 0x68], 1
0x1400012b1: 0f 85 2a 00 00 00    jne  0x1400012e1
0x1400012b7: 0f b6 44 24 60       movzx eax, byte ptr [rsp + 0x60]
0x1400012bc: 83 f8 0a             cmp  eax, 0xa               ; '\n'
0x1400012bf: 0f 84 1c 00 00 00    je   0x1400012e1
0x1400012c5: 83 f8 0d             cmp  eax, 0xd               ; '\r'
0x1400012c8: 0f 84 0a 00 00 00    je   0x1400012d8
0x1400012ce: 48 ff c7             inc  rdi
0x1400012d1: 88 44 1e ff          mov  byte ptr [rsi + rbx - 1], al
0x1400012d5: 48 ff c3             inc  rbx
0x1400012d8: 48 39 eb             cmp  rbx, rbp
0x1400012db: 0f 82 a6 ff ff ff    jb   0x140001287
0x1400012e1: 48 8b 5c 24 70       mov  rbx, qword ptr [rsp + 0x70]
0x1400012e6: 44 88 3c 3e          mov  byte ptr [rsi + rdi], r15b
0x1400012ea: e9 04 00 00 00       jmp  0x1400012f3
0x1400012ef: 44 88 3c 3e          mov  byte ptr [rsi + rdi], r15b
0x1400012f3: 48 83 c4 30          add  rsp, 0x30
0x1400012f7: 41 5f                pop  r15
0x1400012f9: 41 5e                pop  r14
0x1400012fb: 5f                   pop  rdi
0x1400012fc: 5e                   pop  rsi
0x1400012fd: 5d                   pop  rbp
0x1400012fe: c3                   ret
```

```c
void sub_140001250(char *buf, size_t cap)
{
    HANDLE hIn = GetStdHandle(STD_INPUT_HANDLE);
    size_t count = 0;
    if (cap > 1) {
        for (size_t pos = 1; pos < cap; ) {
            uint8_t ch = 0;
            DWORD got = 0;
            if (!ReadFile(hIn, &ch, 1, &got, NULL) || got != 1 || ch == '\n')
                break;
            if (ch != '\r') {
                buf[pos - 1] = (char)ch;
                ++count;
                ++pos;
            }
        }
    }
    buf[count] = '\0';
}
```

#### `sub_140001810` (`write_cstr`, `86` bytes)

```asm
0x140001810: 48 89 5c 24 10       mov  qword ptr [rsp + 0x10], rbx
0x140001815: 57                   push rdi
0x140001816: 48 83 ec 30          sub  rsp, 0x30
0x14000181a: 48 89 cf             mov  rdi, rcx
0x14000181d: 31 db                xor  ebx, ebx
0x14000181f: 80 39 00             cmp  byte ptr [rcx], 0
0x140001822: 0f 84 0d 00 00 00    je   0x140001835
0x140001828: 48 ff c3             inc  rbx
0x14000182b: 80 3c 19 00          cmp  byte ptr [rcx + rbx], 0
0x14000182f: 0f 85 f3 ff ff ff    jne  0x140001828
0x140001835: b9 f5 ff ff ff       mov  ecx, 0xfffffff5
0x14000183a: e8 56 03 00 00       call sub_140001b95          ; GetStdHandle
0x14000183f: 48 c7 44 24 20 00 00 00 00  mov qword ptr [rsp + 0x20], 0
0x140001848: 4c 8d 4c 24 40       lea  r9, [rsp + 0x40]
0x14000184d: 41 89 d8             mov  r8d, ebx
0x140001850: 48 89 fa             mov  rdx, rdi
0x140001853: 48 89 c1             mov  rcx, rax
0x140001856: e8 46 03 00 00       call sub_140001ba1          ; WriteFile
0x14000185b: 48 8b 5c 24 48       mov  rbx, qword ptr [rsp + 0x48]
0x140001860: 48 83 c4 30          add  rsp, 0x30
0x140001864: 5f                   pop  rdi
0x140001865: c3                   ret
```

```c
void sub_140001810(const char *s)
{
    DWORD written = 0;
    size_t len = 0;
    while (s[len] != '\0')
        ++len;
    WriteFile(GetStdHandle(STD_OUTPUT_HANDLE), s, (DWORD)len, &written, NULL);
}
```

### 9.3 Leaf String and Constant-Time Comparison Routines (`sub_1400017b0`, `sub_1400017f0`, `sub_140001880`)

#### `sub_1400017b0` (`strcmp_eq`, `53` bytes)

```asm
0x1400017b0: 0f b6 01             movzx eax, byte ptr [rcx]
0x1400017b3: 49 89 c8             mov   r8, rcx
0x1400017b6: 84 c0                test  al, al
0x1400017b8: 0f 84 1a 00 00 00    je    0x1400017d8
0x1400017be: 38 02                cmp   byte ptr [rdx], al
0x1400017c0: 0f 85 12 00 00 00    jne   0x1400017d8
0x1400017c6: 49 ff c0             inc   r8
0x1400017c9: 48 ff c2             inc   rdx
0x1400017cc: 41 0f b6 00          movzx eax, byte ptr [r8]
0x1400017d0: 84 c0                test  al, al
0x1400017d2: 0f 85 e6 ff ff ff    jne   0x1400017be
0x1400017d8: 0f b6 0a             movzx ecx, byte ptr [rdx]
0x1400017db: 41 38 08             cmp   byte ptr [r8], cl
0x1400017de: 0f 94 c0             sete  al
0x1400017e1: 0f b6 c0             movzx eax, al
0x1400017e4: c3                   ret
```

```c
int sub_1400017b0(const char *a, const char *b)
{
    while (*a != '\0' && *a == *b) {
        ++a;
        ++b;
    }
    return *(const uint8_t *)a == *(const uint8_t *)b;
}
```

#### `sub_1400017f0` (`strlen`, `25` bytes)

```asm
0x1400017f0: 31 c0                xor  eax, eax
0x1400017f2: 80 39 00             cmp  byte ptr [rcx], 0
0x1400017f5: 0f 84 0d 00 00 00    je   0x140001808
0x1400017fb: 48 ff c0             inc  rax
0x1400017fe: 80 3c 01 00          cmp  byte ptr [rcx + rax], 0
0x140001802: 0f 85 f3 ff ff ff    jne  0x1400017fb
0x140001808: c3                   ret
```

```c
size_t sub_1400017f0(const char *s)
{
    size_t n = 0;
    while (s[n] != '\0')
        ++n;
    return n;
}
```

#### `sub_140001880` (`ct_memcmp`, `67` bytes)

```asm
0x140001880: c6 44 24 18 00       mov   byte ptr [rsp + 0x18], 0
0x140001885: 49 89 d1             mov   r9, rdx
0x140001888: 4d 85 c0             test  r8, r8
0x14000188b: 0f 84 24 00 00 00    je    0x1400018b5
0x140001891: 49 29 c9             sub   r9, rcx
0x140001894: 42 0f b6 04 09       movzx eax, byte ptr [rcx + r9]
0x140001899: 0f b6 11             movzx edx, byte ptr [rcx]
0x14000189c: 30 d0                xor   al, dl
0x14000189e: 48 ff c1             inc   rcx
0x1400018a1: 0f b6 54 24 18       movzx edx, byte ptr [rsp + 0x18]
0x1400018a6: 08 d0                or    al, dl
0x1400018a8: 88 44 24 18          mov   byte ptr [rsp + 0x18], al
0x1400018ac: 49 ff c8             dec   r8
0x1400018af: 0f 85 df ff ff ff    jne   0x140001894
0x1400018b5: 0f b6 44 24 18       movzx eax, byte ptr [rsp + 0x18]
0x1400018ba: 84 c0                test  al, al
0x1400018bc: 0f 94 c0             sete  al
0x1400018bf: 0f b6 c0             movzx eax, al
0x1400018c2: c3                   ret
```

```c
int sub_140001880(const uint8_t *a, const uint8_t *b, size_t len)
{
    volatile uint8_t diff = 0;
    for (size_t i = 0; i < len; ++i)
        diff = (uint8_t)(diff | (a[i] ^ b[i]));
    return diff == 0;
}
```

### 9.4 Cryptographic Primitives (`sub_1400018d0`, `sub_140001920`, `sub_140001a10`, `sub_140001a40`, `sub_140001a80`)

#### `sub_1400018d0` (`hmac_sha256`, `52` bytes) and `sub_140001a40` (`sha256_hash`, `44` bytes)

```asm
; sub_1400018d0: HMAC-SHA256 wrapper (passes L"SHA256" and dwFlags = BCRYPT_ALG_HANDLE_HMAC_FLAG = 8)
0x1400018d0: 48 83 ec 48          sub  rsp, 0x48
0x1400018d4: 48 8b 44 24 70       mov  rax, qword ptr [rsp + 0x70]
0x1400018d9: 48 89 44 24 30       mov  qword ptr [rsp + 0x30], rax
0x1400018de: 4c 89 4c 24 28       mov  qword ptr [rsp + 0x28], r9
0x1400018e3: 4c 89 44 24 20       mov  qword ptr [rsp + 0x20], r8
0x1400018e8: 49 89 d1             mov  r9, rdx
0x1400018eb: 49 89 c8             mov  r8, rcx
0x1400018ee: ba 08 00 00 00       mov  edx, 8
0x1400018f3: 48 8d 0d de 17 00 00 lea  rcx, [rip + 0x17de]    ; 0x1400030d8 L"SHA256"
0x1400018fa: e8 81 01 00 00       call sub_140001a80
0x1400018ff: 48 83 c4 48          add  rsp, 0x48
0x140001903: c3                   ret

; sub_140001a40: unkeyed SHA-256 wrapper (passes L"SHA256" and dwFlags = 0)
0x140001a40: 48 83 ec 48          sub  rsp, 0x48
0x140001a44: 4c 89 44 24 30       mov  qword ptr [rsp + 0x30], r8
0x140001a49: 48 89 54 24 28       mov  qword ptr [rsp + 0x28], rdx
0x140001a4e: 48 89 4c 24 20       mov  qword ptr [rsp + 0x20], rcx
0x140001a53: 45 31 c9             xor  r9d, r9d
0x140001a56: 45 31 c0             xor  r8d, r8d
0x140001a59: 31 d2                xor  edx, edx
0x140001a5b: 48 8d 0d 76 16 00 00 lea  rcx, [rip + 0x1676]    ; 0x1400030d8 L"SHA256"
0x140001a62: e8 19 00 00 00       call sub_140001a80
0x140001a67: 48 83 c4 48          add  rsp, 0x48
0x140001a6b: c3                   ret
```

```c
int sub_1400018d0(const uint8_t *key, ULONG key_len, const uint8_t *msg, ULONG msg_len, uint8_t out[32])
{
    return sub_140001a80(L"SHA256", BCRYPT_ALG_HANDLE_HMAC_FLAG, key, key_len, msg, msg_len, out);
}

int sub_140001a40(const uint8_t *msg, ULONG msg_len, uint8_t out[32])
{
    return sub_140001a80(L"SHA256", 0, NULL, 0, msg, msg_len, out);
}
```

#### `sub_140001920` (`pbkdf2_sha256`, `194` bytes)

```asm
0x140001920: 48 89 5c 24 08       mov  qword ptr [rsp + 8], rbx
0x140001925: 48 89 6c 24 10       mov  qword ptr [rsp + 0x10], rbp
0x14000192a: 48 89 74 24 18       mov  qword ptr [rsp + 0x18], rsi
0x14000192f: 57                   push rdi
0x140001930: 48 83 ec 60          sub  rsp, 0x60
0x140001934: 4c 89 cb             mov  rbx, r9
0x140001937: 4c 89 c7             mov  rdi, r8
0x14000193a: 48 89 d6             mov  rsi, rdx
0x14000193d: 48 89 cd             mov  rbp, rcx
0x140001940: 41 b9 08 00 00 00    mov  r9d, 8                 ; BCRYPT_ALG_HANDLE_HMAC_FLAG
0x140001946: 45 31 c0             xor  r8d, r8d
0x140001949: 48 8d 15 88 17 00 00 lea  rdx, [rip + 0x1788]    ; 0x1400030d8 L"SHA256"
0x140001950: 48 8d 4c 24 50       lea  rcx, [rsp + 0x50]
0x140001955: 48 c7 44 24 50 00 00 00 00  mov qword ptr [rsp + 0x50], 0
0x14000195e: e8 56 02 00 00       call sub_140001bb9          ; BCryptOpenAlgorithmProvider
0x140001963: 85 c0                test eax, eax
0x140001965: 0f 89 07 00 00 00    jns  0x140001972
0x14000196b: 31 c0                xor  eax, eax
0x14000196d: e9 58 00 00 00       jmp  0x1400019ca
0x140001972: c7 44 24 40 00 00 00 00  mov dword ptr [rsp + 0x40], 0
0x14000197a: 8b 84 24 a0 00 00 00 mov  eax, dword ptr [rsp + 0xa0]
0x140001981: 89 44 24 38          mov  dword ptr [rsp + 0x38], eax
0x140001985: 48 8b 84 24 98 00 00 00  mov rax, qword ptr [rsp + 0x98]
0x14000198d: 48 89 44 24 30       mov  qword ptr [rsp + 0x30], rax
0x140001992: 8b 84 24 90 00 00 00 mov  eax, dword ptr [rsp + 0x90]
0x140001999: 48 89 44 24 28       mov  qword ptr [rsp + 0x28], rax
0x14000199e: 89 5c 24 20          mov  dword ptr [rsp + 0x20], ebx
0x1400019a2: 49 89 f9             mov  r9, rdi
0x1400019a5: 41 89 f0             mov  r8d, esi
0x1400019a8: 48 89 ea             mov  rdx, rbp
0x1400019ab: 48 8b 4c 24 50       mov  rcx, qword ptr [rsp + 0x50]
0x1400019b0: e8 2e 02 00 00       call sub_140001be3          ; BCryptDeriveKeyPBKDF2
0x1400019b5: 89 c3                mov  ebx, eax
0x1400019b7: 31 d2                xor  edx, edx
0x1400019b9: 48 8b 4c 24 50       mov  rcx, qword ptr [rsp + 0x50]
0x1400019be: e8 fc 01 00 00       call sub_140001bbf          ; BCryptCloseAlgorithmProvider
0x1400019c3: f7 d3                not  ebx
0x1400019c5: c1 eb 1f             shr  ebx, 0x1f
0x1400019c8: 89 d8                mov  eax, ebx
0x1400019ca: 48 8b 5c 24 70       mov  rbx, qword ptr [rsp + 0x70]
0x1400019cf: 48 8b 6c 24 78       mov  rbp, qword ptr [rsp + 0x78]
0x1400019d4: 48 8b b4 24 80 00 00 00  mov rsi, qword ptr [rsp + 0x80]
0x1400019dc: 48 83 c4 60          add  rsp, 0x60
0x1400019e0: 5f                   pop  rdi
0x1400019e1: c3                   ret
```

```c
int sub_140001920(
    const uint8_t *pass, ULONG pass_len,
    const uint8_t *salt, ULONG salt_len,
    ULONG iterations, uint8_t *out, ULONG out_len)
{
    BCRYPT_ALG_HANDLE hAlg = NULL;
    if (BCryptOpenAlgorithmProvider(&hAlg, L"SHA256", NULL, BCRYPT_ALG_HANDLE_HMAC_FLAG) < 0)
        return 0;
    NTSTATUS st = BCryptDeriveKeyPBKDF2(
        hAlg, (PUCHAR)pass, pass_len, (PUCHAR)salt, salt_len,
        (ULONGLONG)iterations, out, out_len, 0);
    BCryptCloseAlgorithmProvider(hAlg, 0);
    return (int)((~((uint32_t)st)) >> 31);
}
```

#### `sub_140001a10` (`random_bytes`, `33` bytes) and `sub_140001a80` (`bcrypt_hash_helper`, `231` bytes)

```asm
; sub_140001a10: BCryptGenRandom wrapper
0x140001a10: 48 83 ec 28          sub  rsp, 0x28
0x140001a14: 41 89 d0             mov  r8d, edx
0x140001a17: 48 89 ca             mov  rdx, rcx
0x140001a1a: 41 b9 02 00 00 00    mov  r9d, 2                 ; BCRYPT_USE_SYSTEM_PREFERRED_RNG
0x140001a20: 31 c9                xor  ecx, ecx
0x140001a22: e8 b6 01 00 00       call sub_140001bdd          ; BCryptGenRandom
0x140001a27: f7 d0                not  eax
0x140001a29: c1 e8 1f             shr  eax, 0x1f
0x140001a2c: 48 83 c4 28          add  rsp, 0x28
0x140001a30: c3                   ret

; sub_140001a80: generic BCrypt hash / HMAC pipeline
0x140001a80: 48 89 5c 24 08       mov  qword ptr [rsp + 8], rbx
0x140001a85: 48 89 74 24 10       mov  qword ptr [rsp + 0x10], rsi
0x140001a8a: 57                   push rdi
0x140001a8b: 48 83 ec 50          sub  rsp, 0x50
0x140001a8f: 48 c7 44 24 48 00 00 00 00  mov qword ptr [rsp + 0x48], 0
0x140001a98: 48 c7 44 24 40 00 00 00 00  mov qword ptr [rsp + 0x40], 0
0x140001aa1: 4c 89 cf             mov  rdi, r9
0x140001aa4: 4c 89 c6             mov  rsi, r8
0x140001aa7: 41 89 d1             mov  r9d, edx
0x140001aaa: 45 31 c0             xor  r8d, r8d
0x140001aad: 48 89 ca             mov  rdx, rcx
0x140001ab0: 48 8d 4c 24 48       lea  rcx, [rsp + 0x48]
0x140001ab5: 31 db                xor  ebx, ebx
0x140001ab7: e8 fd 00 00 00       call sub_140001bb9          ; BCryptOpenAlgorithmProvider
0x140001abc: 85 c0                test eax, eax
0x140001abe: 0f 89 07 00 00 00    jns  0x140001acb
0x140001ac4: 31 c0                xor  eax, eax
0x140001ac6: e9 8c 00 00 00       jmp  0x140001b57
0x140001acb: 89 5c 24 30          mov  dword ptr [rsp + 0x30], ebx
0x140001acf: 89 7c 24 28          mov  dword ptr [rsp + 0x28], edi
0x140001ad3: 48 89 74 24 20       mov  qword ptr [rsp + 0x20], rsi
0x140001ad8: 45 31 c9             xor  r9d, r9d
0x140001adb: 45 31 c0             xor  r8d, r8d
0x140001ade: 48 8d 54 24 40       lea  rdx, [rsp + 0x40]
0x140001ae3: 48 8b 4c 24 48       mov  rcx, qword ptr [rsp + 0x48]
0x140001ae8: e8 d8 00 00 00       call sub_140001bc5          ; BCryptCreateHash
0x140001aed: 85 c0                test eax, eax
0x140001aef: 0f 88 54 00 00 00    js   0x140001b49
0x140001af5: 45 31 c9             xor  r9d, r9d
0x140001af8: 44 8b 84 24 88 00 00 00  mov r8d, dword ptr [rsp + 0x88]
0x140001b00: 48 8b 94 24 80 00 00 00  mov rdx, qword ptr [rsp + 0x80]
0x140001b08: 48 8b 4c 24 40       mov  rcx, qword ptr [rsp + 0x40]
0x140001b0d: e8 b9 00 00 00       call sub_140001bcb          ; BCryptHashData
0x140001b12: 85 c0                test eax, eax
0x140001b14: 0f 88 25 00 00 00    js   0x140001b3f
0x140001b1a: 45 31 c9             xor  r9d, r9d
0x140001b1d: 41 b8 20 00 00 00    mov  r8d, 0x20
0x140001b23: 48 8b 94 24 90 00 00 00  mov rdx, qword ptr [rsp + 0x90]
0x140001b2b: 48 8b 4c 24 40       mov  rcx, qword ptr [rsp + 0x40]
0x140001b30: e8 9c 00 00 00       call sub_140001bd1          ; BCryptFinishHash
0x140001b35: 85 c0                test eax, eax
0x140001b37: b9 01 00 00 00       mov  ecx, 1
0x140001b3c: 0f 49 d9             cmovns ebx, ecx
0x140001b3f: 48 8b 4c 24 40       mov  rcx, qword ptr [rsp + 0x40]
0x140001b44: e8 8e 00 00 00       call sub_140001bd7          ; BCryptDestroyHash
0x140001b49: 31 d2                xor  edx, edx
0x140001b4b: 48 8b 4c 24 48       mov  rcx, qword ptr [rsp + 0x48]
0x140001b50: e8 6a 00 00 00       call sub_140001bbf          ; BCryptCloseAlgorithmProvider
0x140001b55: 89 d8                mov  eax, ebx
0x140001b57: 48 8b 5c 24 60       mov  rbx, qword ptr [rsp + 0x60]
0x140001b5c: 48 8b 74 24 68       mov  rsi, qword ptr [rsp + 0x68]
0x140001b61: 48 83 c4 50          add  rsp, 0x50
0x140001b65: 5f                   pop  rdi
0x140001b66: c3                   ret
```

```c
int sub_140001a10(uint8_t *buf, ULONG len)
{
    NTSTATUS st = BCryptGenRandom(NULL, buf, len, BCRYPT_USE_SYSTEM_PREFERRED_RNG);
    return (int)((~((uint32_t)st)) >> 31);
}

int sub_140001a80(
    LPCWSTR algId, ULONG flags,
    const uint8_t *secret, ULONG secret_len,
    const uint8_t *data, ULONG data_len,
    uint8_t out[32])
{
    BCRYPT_ALG_HANDLE hAlg = NULL;
    BCRYPT_HASH_HANDLE hHash = NULL;
    int ok = 0;
    if (BCryptOpenAlgorithmProvider(&hAlg, algId, NULL, flags) < 0)
        return 0;
    if (BCryptCreateHash(hAlg, &hHash, NULL, 0, (PUCHAR)secret, secret_len, 0) >= 0) {
        if (BCryptHashData(hHash, (PUCHAR)data, data_len, 0) >= 0 &&
            BCryptFinishHash(hHash, out, 32, 0) >= 0) {
            ok = 1;
        }
        BCryptDestroyHash(hHash);
    }
    BCryptCloseAlgorithmProvider(hAlg, 0);
    return ok;
}
```

### 9.5 Main Interactive Authentication Routine (`sub_140001330`, `1,012` bytes, `214` instructions)

`sub_140001330` is the largest routine in the binary (`42` VM hooks lifted across `0x140001330..0x140001723`, where the compiler inlined `prompt_and_read`, `prompt_and_read_no_echo`, `strcmp_eq`, `strlen`, and `write_cstr` directly into `main` while calling `sub_140001920` and `sub_140001880` through entry thunks `sub_14000101e` and `sub_140001019`):

```asm
0x140001330: 55                         push rbp
0x140001331: 53                         push rbx
0x140001332: 56                         push rsi
0x140001333: 57                         push rdi
0x140001334: 41 55                      push r13
0x140001336: 48 81 ec b0 01 00 00       sub  rsp, 0x1b0
0x14000133d: 48 8d ac 24 00 01 00 00    lea  rbp, [rsp + 0x100]
0x140001345: 45 31 ed                   xor  r13d, r13d
0x140001348: 48 8d 3d f9 1c 00 00       lea  rdi, [rip + 0x1cf9]     ; 0x140003048 "Username: "
0x14000134f: 31 db                      xor  ebx, ebx
0x140001351: 48 ff c3                   inc  rbx
0x140001354: 80 3c 1f 00                cmp  byte ptr [rdi + rbx], 0
0x140001358: 0f 85 f3 ff ff ff          jne  0x140001351
0x14000135e: b9 f5 ff ff ff             mov  ecx, 0xfffffff5         ; STD_OUTPUT_HANDLE
0x140001363: e8 2d 08 00 00             call sub_140001b95           ; GetStdHandle
0x140001368: 4c 89 6c 24 20             mov  qword ptr [rsp + 0x20], r13
0x14000136d: 4c 8d 8d e0 00 00 00       lea  r9, [rbp + 0xe0]
0x140001374: 41 89 d8                   mov  r8d, ebx
0x140001377: 48 89 fa                   mov  rdx, rdi
0x14000137a: 48 89 c1                   mov  rcx, rax
0x14000137d: e8 1f 08 00 00             call sub_140001ba1           ; WriteFile("Username: ")
0x140001382: b9 f6 ff ff ff             mov  ecx, 0xfffffff6         ; STD_INPUT_HANDLE
0x140001387: e8 09 08 00 00             call sub_140001b95           ; GetStdHandle
0x14000138c: 4c 89 ef                   mov  rdi, r13
0x14000138f: 48 89 c6                   mov  rsi, rax
0x140001392: bb 01 00 00 00             mov  ebx, 1
0x140001397: 4c 89 6c 24 20             mov  qword ptr [rsp + 0x20], r13
0x14000139c: 4c 8d 8d e8 00 00 00       lea  r9, [rbp + 0xe8]
0x1400013a3: 41 b8 01 00 00 00          mov  r8d, 1
0x1400013a9: 48 8d 95 e0 00 00 00       lea  rdx, [rbp + 0xe0]
0x1400013b0: 48 89 f1                   mov  rcx, rsi
0x1400013b3: e8 e3 07 00 00             call sub_140001b9b           ; ReadFile (username byte loop)
0x1400013b8: 85 c0                      test eax, eax
0x1400013ba: 0f 84 3a 00 00 00          je   0x1400013fa
0x1400013c0: 83 bd e8 00 00 00 01       cmp  dword ptr [rbp + 0xe8], 1
0x1400013c7: 0f 85 2d 00 00 00          jne  0x1400013fa
0x1400013cd: 0f b6 85 e0 00 00 00       movzx eax, byte ptr [rbp + 0xe0]
0x1400013d4: 83 f8 0a                   cmp  eax, 0xa
0x1400013d7: 0f 84 1d 00 00 00          je   0x1400013fa
0x1400013dd: 83 f8 0d                   cmp  eax, 0xd
0x1400013e0: 0f 84 0a 00 00 00          je   0x1400013f0
0x1400013e6: 48 ff c7                   inc  rdi
0x1400013e9: 88 44 1c 5f                mov  byte ptr [rsp + rbx + 0x5f], al
0x1400013ed: 48 ff c3                   inc  rbx
0x1400013f0: 48 83 fb 40                cmp  rbx, 0x40               ; 64-byte username cap
0x1400013f4: 0f 82 9d ff ff ff          jb   0x140001397
0x1400013fa: 44 88 6c 3c 60             mov  byte ptr [rsp + rdi + 0x60], r13b
0x1400013ff: 80 7c 24 60 00             cmp  byte ptr [rsp + 0x60], 0
0x140001404: 0f 85 1c 00 00 00          jne  0x140001426
0x14000140a: 48 8d 3d 47 1c 00 00       lea  rdi, [rip + 0x1c47]     ; 0x140003058 "Empty username.\n"
0x140001411: 4c 89 eb                   mov  rbx, r13
0x140001414: 48 ff c3                   inc  rbx
0x140001417: 80 3c 1f 00                cmp  byte ptr [rdi + rbx], 0
0x14000141b: 0f 85 f3 ff ff ff          jne  0x140001414
0x140001421: e9 c7 02 00 00             jmp  0x1400016ed
0x140001426: 4c 89 a4 24 f8 01 00 00    mov  qword ptr [rsp + 0x1f8], r12
0x14000142e: 4c 89 b4 24 a8 01 00 00    mov  qword ptr [rsp + 0x1a8], r14
0x140001436: 4c 89 bc 24 a0 01 00 00    mov  qword ptr [rsp + 0x1a0], r15
0x14000143e: b9 f6 ff ff ff             mov  ecx, 0xfffffff6
0x140001443: e8 4d 07 00 00             call sub_140001b95           ; GetStdHandle
0x140001448: 44 89 ad e8 00 00 00       mov  dword ptr [rbp + 0xe8], r13d
0x14000144f: 48 8d 95 e8 00 00 00       lea  rdx, [rbp + 0xe8]
0x140001456: 49 89 c7                   mov  r15, rax
0x140001459: 48 89 c1                   mov  rcx, rax
0x14000145c: e8 4c 07 00 00             call sub_140001bad           ; GetConsoleMode
0x140001461: 41 89 c4                   mov  r12d, eax
0x140001464: 48 8d 35 05 1c 00 00       lea  rsi, [rip + 0x1c05]     ; 0x140003070 "Password: "
0x14000146b: 4c 89 eb                   mov  rbx, r13
0x14000146e: 48 ff c3                   inc  rbx
0x140001471: 80 3c 1e 00                cmp  byte ptr [rsi + rbx], 0
0x140001475: 0f 85 f3 ff ff ff          jne  0x14000146e
0x14000147b: b9 f5 ff ff ff             mov  ecx, 0xfffffff5
0x140001480: e8 10 07 00 00             call sub_140001b95           ; GetStdHandle
0x140001485: 4c 89 6c 24 20             mov  qword ptr [rsp + 0x20], r13
0x14000148a: 4c 8d 8d e0 00 00 00       lea  r9, [rbp + 0xe0]
0x140001491: 41 89 d8                   mov  r8d, ebx
0x140001494: 48 89 f2                   mov  rdx, rsi
0x140001497: 48 89 c1                   mov  rcx, rax
0x14000149a: e8 02 07 00 00             call sub_140001ba1           ; WriteFile("Password: ")
0x14000149f: 45 85 e4                   test r12d, r12d
0x1400014a2: 0f 84 11 00 00 00          je   0x1400014b9
0x1400014a8: 8b 95 e8 00 00 00          mov  edx, dword ptr [rbp + 0xe8]
0x1400014ae: 83 e2 fb                   and  edx, 0xfffffffb
0x1400014b1: 4c 89 f9                   mov  rcx, r15
0x1400014b4: e8 fa 06 00 00             call sub_140001bb3           ; SetConsoleMode (echo off)
0x1400014b9: b9 f6 ff ff ff             mov  ecx, 0xfffffff6
0x1400014be: e8 d2 06 00 00             call sub_140001b95           ; GetStdHandle
0x1400014c3: 49 89 c6                   mov  r14, rax
0x1400014c6: 4c 89 ee                   mov  rsi, r13
0x1400014c9: bb 01 00 00 00             mov  ebx, 1
0x1400014ce: 4c 89 6c 24 20             mov  qword ptr [rsp + 0x20], r13
0x1400014d3: 4c 8d 8d f0 00 00 00       lea  r9, [rbp + 0xf0]
0x1400014da: 41 b8 01 00 00 00          mov  r8d, 1
0x1400014e0: 48 8d 95 e0 00 00 00       lea  rdx, [rbp + 0xe0]
0x1400014e7: 4c 89 f1                   mov  rcx, r14
0x1400014ea: e8 ac 06 00 00             call sub_140001b9b           ; ReadFile (password byte loop)
0x1400014ef: 85 c0                      test eax, eax
0x1400014f1: 0f 84 3d 00 00 00          je   0x140001534
0x1400014f7: 83 bd f0 00 00 00 01       cmp  dword ptr [rbp + 0xf0], 1
0x1400014fe: 0f 85 30 00 00 00          jne  0x140001534
0x140001504: 0f b6 85 e0 00 00 00       movzx eax, byte ptr [rbp + 0xe0]
0x14000150b: 83 f8 0a                   cmp  eax, 0xa
0x14000150e: 0f 84 20 00 00 00          je   0x140001534
0x140001514: 83 f8 0d                   cmp  eax, 0xd
0x140001517: 0f 84 0a 00 00 00          je   0x140001527
0x14000151d: 48 ff c6                   inc  rsi
0x140001520: 88 44 1d 9f                mov  byte ptr [rbp + rbx - 0x61], al
0x140001524: 48 ff c3                   inc  rbx
0x140001527: 48 81 fb 00 01 00 00       cmp  rbx, 0x100              ; 256-byte password cap
0x14000152e: 0f 82 9a ff ff ff          jb   0x1400014ce
0x140001534: 44 88 6c 35 a0             mov  byte ptr [rbp + rsi - 0x60], r13b
0x140001539: 45 85 e4                   test r12d, r12d
0x14000153c: 0f 84 0e 00 00 00          je   0x140001550
0x140001542: 8b 95 e8 00 00 00          mov  edx, dword ptr [rbp + 0xe8]
0x140001548: 4c 89 f9                   mov  rcx, r15
0x14000154b: e8 63 06 00 00             call sub_140001bb3           ; SetConsoleMode (restore)
0x140001550: 48 8d 35 ed 1a 00 00       lea  rsi, [rip + 0x1aed]     ; 0x140003044 "\n"
0x140001557: 4c 89 eb                   mov  rbx, r13
0x14000155a: 48 ff c3                   inc  rbx
0x14000155d: 80 3c 1e 00                cmp  byte ptr [rsi + rbx], 0
0x140001561: 0f 85 f3 ff ff ff          jne  0x14000155a
0x140001567: b9 f5 ff ff ff             mov  ecx, 0xfffffff5
0x14000156c: e8 24 06 00 00             call sub_140001b95           ; GetStdHandle
0x140001571: 4c 89 6c 24 20             mov  qword ptr [rsp + 0x20], r13
0x140001576: 4c 8d 8d e0 00 00 00       lea  r9, [rbp + 0xe0]
0x14000157d: 41 89 d8                   mov  r8d, ebx
0x140001580: 48 89 f2                   mov  rdx, rsi
0x140001583: 48 89 c1                   mov  rcx, rax
0x140001586: e8 16 06 00 00             call sub_140001ba1           ; WriteFile("\n")
0x14000158b: 80 7d a0 00                cmp  byte ptr [rbp - 0x60], 0
0x14000158f: 0f 85 34 00 00 00          jne  0x1400015c9
0x140001595: 48 8d 3d e4 1a 00 00       lea  rdi, [rip + 0x1ae4]     ; 0x140003080 "Empty password.\n"
0x14000159c: 4c 89 eb                   mov  rbx, r13
0x14000159f: 48 ff c3                   inc  rbx
0x1400015a2: 80 3c 1f 00                cmp  byte ptr [rdi + rbx], 0
0x1400015a6: 0f 85 f3 ff ff ff          jne  0x14000159f
0x1400015ac: 4c 8b a4 24 f8 01 00 00    mov  r12, qword ptr [rsp + 0x1f8]
0x1400015b4: 4c 8b b4 24 a8 01 00 00    mov  r14, qword ptr [rsp + 0x1a8]
0x1400015bc: 4c 8b bc 24 a0 01 00 00    mov  r15, qword ptr [rsp + 0x1a0]
0x1400015c4: e9 24 01 00 00             jmp  0x1400016ed
0x1400015c9: 48 8d 4c 24 60             lea  rcx, [rsp + 0x60]       ; username
0x1400015ce: 48 8d 05 2b 1a 00 00       lea  rax, [rip + 0x1a2b]     ; 0x140003000 "admin"
0x1400015d5: 0f b6 39                   movzx edi, byte ptr [rcx]
0x1400015d8: 40 38 38                   cmp  byte ptr [rax], dil
0x1400015db: 0f 85 0f 00 00 00          jne  0x1400015f0
0x1400015e1: 48 ff c1                   inc  rcx
0x1400015e4: 48 ff c0                   inc  rax
0x1400015e7: 40 84 ff                   test dil, dil
0x1400015ea: 0f 85 e5 ff ff ff          jne  0x1400015d5
0x1400015f0: 0f b6 00                   movzx eax, byte ptr [rax]
0x1400015f3: 38 01                      cmp  byte ptr [rcx], al
0x1400015f5: 0f 85 c3 00 00 00          jne  0x1400016be
0x1400015fb: 4c 89 ea                   mov  rdx, r13
0x1400015fe: 48 ff c2                   inc  rdx
0x140001601: 80 7c 15 a0 00             cmp  byte ptr [rbp + rdx - 0x60], 0
0x140001606: 0f 85 f2 ff ff ff          jne  0x1400015fe
0x14000160c: 48 c7 44 24 30 20 00 00 00 mov  qword ptr [rsp + 0x30], 0x20   ; dkLen = 32
0x140001615: 48 8d 44 24 40             lea  rax, [rsp + 0x40]              ; derived[32]
0x14000161a: 48 89 44 24 28             mov  qword ptr [rsp + 0x28], rax
0x14000161f: c7 44 24 20 c0 d4 01 00    mov  dword ptr [rsp + 0x20], 0x1d4c0; 120,000 iterations
0x140001627: 41 b9 10 00 00 00          mov  r9d, 0x10                      ; salt_len = 16
0x14000162d: 4c 8d 05 d4 19 00 00       lea  r8, [rip + 0x19d4]             ; 0x140003008 salt
0x140001634: 48 8d 4d a0                lea  rcx, [rbp - 0x60]              ; password
0x140001638: e8 e1 f9 ff ff             call sub_14000101e                  ; -> sub_140001920
0x14000163d: 85 c0                      test eax, eax
0x14000163f: 0f 84 79 00 00 00          je   0x1400016be
0x140001645: 41 b8 20 00 00 00          mov  r8d, 0x20                      ; 32 bytes
0x14000164b: 48 8d 15 c6 19 00 00       lea  rdx, [rip + 0x19c6]            ; 0x140003018 expected hash
0x140001652: 48 8d 4c 24 40             lea  rcx, [rsp + 0x40]              ; derived[32]
0x140001657: e8 bd f9 ff ff             call sub_140001019                  ; -> sub_140001880
0x14000165c: 85 c0                      test eax, eax
0x14000165e: 0f 84 5a 00 00 00          je   0x1400016be
0x140001664: 48 8d 3d 55 1a 00 00       lea  rdi, [rip + 0x1a55]            ; 0x1400030c0 "Access granted.\n"
0x14000166b: 4c 89 eb                   mov  rbx, r13
0x14000166e: 48 ff c3                   inc  rbx
0x140001671: 80 3c 1f 00                cmp  byte ptr [rdi + rbx], 0
0x140001675: 0f 85 f3 ff ff ff          jne  0x14000166e
0x14000167b: b9 f5 ff ff ff             mov  ecx, 0xfffffff5
0x140001680: e8 10 05 00 00             call sub_140001b95                  ; GetStdHandle
0x140001685: 4c 89 6c 24 20             mov  qword ptr [rsp + 0x20], r13
0x14000168a: 4c 8d 8d e0 00 00 00       lea  r9, [rbp + 0xe0]
0x140001691: 41 89 d8                   mov  r8d, ebx
0x140001694: 48 89 fa                   mov  rdx, rdi
0x140001697: 48 89 c1                   mov  rcx, rax
0x14000169a: e8 02 05 00 00             call sub_140001ba1                  ; WriteFile("Access granted.\n")
0x14000169f: 4c 8b a4 24 f8 01 00 00    mov  r12, qword ptr [rsp + 0x1f8]
0x1400016a7: 4c 8b b4 24 a8 01 00 00    mov  r14, qword ptr [rsp + 0x1a8]
0x1400016af: 4c 8b bc 24 a0 01 00 00    mov  r15, qword ptr [rsp + 0x1a0]
0x1400016b7: 31 c0                      xor  eax, eax                       ; return 0
0x1400016b9: e9 58 00 00 00             jmp  0x140001716
0x1400016be: 4c 8b a4 24 f8 01 00 00    mov  r12, qword ptr [rsp + 0x1f8]
0x1400016c6: 4c 8b b4 24 a8 01 00 00    mov  r14, qword ptr [rsp + 0x1a8]
0x1400016ce: 4c 8b bc 24 a0 01 00 00    mov  r15, qword ptr [rsp + 0x1a0]
0x1400016d6: 48 8d 3d bb 19 00 00       lea  rdi, [rip + 0x19bb]            ; 0x140003098 "Invalid username or password.\n"
0x1400016dd: 4c 89 eb                   mov  rbx, r13
0x1400016e0: 48 ff c3                   inc  rbx
0x1400016e3: 80 3c 1f 00                cmp  byte ptr [rdi + rbx], 0
0x1400016e7: 0f 85 f3 ff ff ff          jne  0x1400016e0
0x1400016ed: b9 f5 ff ff ff             mov  ecx, 0xfffffff5
0x1400016f2: e8 9e 04 00 00             call sub_140001b95                  ; GetStdHandle
0x1400016f7: 4c 89 6c 24 20             mov  qword ptr [rsp + 0x20], r13
0x1400016fc: 4c 8d 8d e0 00 00 00       lea  r9, [rbp + 0xe0]
0x140001703: 41 89 d8                   mov  r8d, ebx
0x140001706: 48 89 fa                   mov  rdx, rdi
0x140001709: 48 89 c1                   mov  rcx, rax
0x14000170c: e8 90 04 00 00             call sub_140001ba1                  ; WriteFile(error_msg)
0x140001711: b8 01 00 00 00             mov  eax, 1                         ; return 1
0x140001716: 48 81 c4 b0 01 00 00       add  rsp, 0x1b0
0x14000171d: 41 5d                      pop  r13
0x14000171f: 5f                         pop  rdi
0x140001720: 5e                         pop  rsi
0x140001721: 5b                         pop  rbx
0x140001722: 5d                         pop  rbp
0x140001723: c3                         ret
```

```c
int sub_140001330(void)
{
    char username[64];
    char password[256];
    uint8_t derived[32];

    sub_140001070("Username: ", username, sizeof(username));
    if (username[0] == '\0') {
        sub_140001810("Empty username.\n");
        return 1;
    }

    sub_140001100("Password: ", password, sizeof(password));
    if (password[0] == '\0') {
        sub_140001810("Empty password.\n");
        return 1;
    }

    if (sub_1400017b0(username, "admin") &&
        sub_140001920((const uint8_t *)password, (ULONG)sub_1400017f0(password),
                      kSalt_140003008, 16, 120000, derived, 32) &&
        sub_140001880(derived, kDigest_140003018, 32)) {
        sub_140001810("Access granted.\n");
        return 0;
    }

    sub_140001810("Invalid username or password.\n");
    return 1;
}
```

---

## 10. Engineering Obstacles Encountered and Root-Cause Fixes

Six concrete engineering failures surfaced while unpacking, emulating, and reconstructing `loginvirbox.exe`; each was diagnosed from raw instruction traces and fixed at its architectural root:

1. **Early Unpacker Termination (`ExitProcess(0x0a)`) on Synthetic `GetProcAddress` Stubs:**
   - **Symptom:** Initial unpacking under emulation halted at `ExitProcess(0x0a)` before decompressing `.text@0x1000`.
   - **Root cause:** Between genuine API lookups, the Virbox loader queries `GetProcAddress(hKernel32, "free")`, `"malloc"`, `"NtSetContextThread"`, and `"NtClose"` (`API #116..#248`) to detect naive API hooks that return synthetic addresses for nonexistent exports. In addition, forwarded `KERNEL32.dll` exports (`HeapAlloc` -> `ntdll.RtlAllocateHeap`) must resolve to real callable addresses rather than forwarder strings.
   - **Fix:** Returned `0` (`NULL`) for any symbol absent from the queried module's real PE export directory and resolved export forwarder chains against host system DLLs.
2. **Reflective Unregistered Trial Termination (`ExitProcess(0x58)`) at `0x100002e61f9`:**
   - **Symptom:** After decompressing all sections, execution entered heap PE `0x100002e5000` (`RtlAddFunctionTable` from `0x14001177c`) and exited with code `0x58`.
   - **Root cause:** `0x100002e6032` calls `GetSystemTimeAsFileTime`, converts the `FILETIME` to Unix seconds, and checks `start_epoch <= now_epoch < expiration_epoch` (`0x100002e6062..0x100002e6077`); a zeroed or expired clock decrypts the trial banner and calls `ExitProcess(0x58)`.
   - **Fix:** Returned a valid `FILETIME` inside the active evaluation window during unpacking, and eliminated the reflective heap module permanently by rebuilding from `OEP` (`sub_14000100a`).
3. **Unmapped Read Fault at `sub_1400143e2` (`0x140014404: movsxd rax, dword ptr [rax + 0x3c]`):**
   - **Symptom:** Pre-`OEP` anti-hook verification faulted reading `[rax + 0x3c]` after `sub_14008b068` executed direct `syscall` instructions (`0x14008b087`).
   - **Root cause:** Virbox bypasses user-mode `ntdll.dll` inline hooks by opening `\??\C:\Windows\System32\ntdll.dll` via `NtOpenFile` -> `NtCreateSection` -> `NtMapViewOfSection` and parsing `e_lfanew` (`+0x3c`) and `Machine` (`0x8664`) on the mapped view in `sub_1400143e2`.
   - **Fix:** Mapped the real disk bytes of `C:\Windows\System32\ntdll.dll` (`0x1f0e30` bytes) at `0x7ff900000000` inside `NtMapViewOfSection`.
4. **Cold-Dump Fault at `0x1400dd063` (`mov eax, dword ptr [r9 + 4]`) Inside `op=115` (`sub_1400d58b8`):**
   - **Symptom:** Calling leaf functions (`sub_1400017f0`, `sub_1400017b0`, `sub_140001880`) directly on the `OEP` memory dump without running the full loader faulted at `0x1400dd063` or spun inside decoy bytecode `0x1400dfdd3`.
   - **Root cause:** Function-entry bytecode blocks begin with `73 01 00` (`op=115`), which hashes loader globals with `0x9e3779b97f4a7c15`, runs `cpuid`, and checks `[0x10000167000 + 4]`; hooking `sub_1400d58b8` directly missed internal jumps that re-enter `0x1400a88b0`.
   - **Fix:** Intercepted `mem[RSI] == 0x73` directly at central dispatcher entry `0x1400a88b0` (`RSI += 3`) during isolated function-level equivalence runs, and dropped `op=115` completely during native x86-64 code generation.
5. **Stack Argument Offset Mismatch in `sub_140001920` and Late Callee-Saved Restores in `sub_140001330`:**
   - **Symptom:** Initial lowering of `sub_140001920` read `iterations`, `out`, and `out_len` `8` bytes too low on the stack, and non-empty username error exits in `sub_140001330` left `r12`, `r14`, `r15` unrestored.
   - **Root cause:** `sub_140001920` saves `rbx`, `rbp`, and `rsi` into caller shadow space (`[rsp+8..0x18]`), pushes only `rdi` (`8` bytes), and allocates `sub rsp, 0x60` (`total frame = 0x68`), placing 5th..7th arguments at `[rsp + 0x90]`, `[rsp + 0x98]`, and `[rsp + 0xa0]`. Similarly, `.pdata` entry `#7` (`0x1415`) saves `r12`, `r14`, `r15` only after the empty-username check (`0x140001426`), so exits from empty-password (`0x1400015ac`), invalid-login (`0x1400016be`), and valid-login (`0x14000169f`) must restore them before `0x140001716`, whereas the empty-username jump (`0x140001421 -> 0x1400016ed`) must skip those restores.
   - **Fix:** Aligned `sub_140001920` stack argument displacements to `+0x90/+0x98/+0xa0` and placed `r12/r14/r15` restores on all three post-`0x140001426` exit edges, matching `.pdata` unwind entries `#6..#9`.
6. **Intermittent Native Crash (`0xC0000005`) in Rapid Back-to-Back Runs of Packed `loginvirbox.exe`:**
   - **Symptom:** Launching the original packed `loginvirbox.exe` repeatedly with zero delay occasionally returned `0xC0000005` (`-1073741819`) inside the Virbox multimedia timer / thread anti-debug teardown (`timeSetEvent` in `winmm.dll`), whereas `loginvirbox_devirt.exe` never crashed across any invocation rate.
   - **Fix:** Stripping the entire Virbox runtime (`0x6000..0x18bfff`) and reflective DLL eliminated the race-prone timer thread from `loginvirbox_devirt.exe` altogether.

---

## 11. Before vs. After Binary Comparison, Verification, and Boundaries

### 11.1 Structural Reduction Summary

Rebuilding `loginvirbox_devirt.exe` from the `14` devirtualized `.text` functions (`sub_140001050..sub_140001a80`), unpacked `.rdata` (`0x3000`), original reference `.pdata` (`0x4000`; note that 7 re-assembled functions extend 5–98 bytes past their original `.pdata` `EndAddress` due to near-branch encoding and require updated bounds for full SEH unwinding), and reconstructed `.idata` (`0x5000`) removed all `5` protector sections (`0x6000..0x18bfff`), shrinking the executable from `644,608` bytes to `13,312` bytes (`97.93%` size reduction) and restoring immediate static decompilability in IDA Pro and Ghidra:

| Structural Dimension | `loginvirbox.exe` (Before) | `loginvirbox_devirt.exe` (After) |
|---|---|---|
| On-Disk Size | `644,608` B | `13,312` B (`-97.93%`) |
| Virtual Image Size (`SizeOfImage`) | `1,622,016` B (`0x18c000`) | `24,576` B (`0x6000`) |
| Entry Point | `sub_14014cbc8` (packed loader) | `sub_14000100a` -> `sub_140001050` (`OEP`) |
| VM Interpreter & Bytecode Sections | `886,104` B `.text@0x6000` + `53,864` B `.data@0xdf000` | `0` B (completely removed) |
| Reflective Heap Trial DLL | Mapped at `0x100002e5000` (`ExitProcess(0x58)` nag) | `0` B (completely removed) |
| `.text` VM Hooks (`e9` -> `VMENTER`) | `99` active hooks across `14` functions | `0` hooks (`562` native x86-64 instructions) |
| Import Table (`.idata`) | `2` decoy imports + `14` `.text@0x6000` wrapper stubs | `14` direct standard PE imports (`KERNEL32.dll`, `bcrypt.dll`) |
| Exception Table (`.pdata`) | Hidden (`RVA = 0`) | Active (`RVA = 0x4000`, `16` `RUNTIME_FUNCTION` records) |
