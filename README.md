# thread-state-warp

ThreadStateChange per-thread freeze with APC CONTEXT.Rip redirect and handle-close implicit resume.

## Primitive chain

thread-state-warp freezes one thread in a target process through a ThreadStateChange
object, redirects its instruction pointer via a special user APC that writes CONTEXT.Rip,
and resumes execution by closing the state-change handle.

### 1. Per-thread scheduler freeze via ThreadStateChange

NtCreateThreadStateChange allocates a thread state change object (PspThreadStateChangeType,
distinct from ProcessStateChange). NtChangeThreadState with action=0 invokes PsFreezeThread,
which calls KeFreezeSingleThread and then KiSuspendThread. This path uses the scheduler-level
freeze primitive rather than PspSuspendThread. As a result, the per-thread
EtwTiLogSuspendResumeThread event does not fire. Only the target thread is affected; all other
threads in the process continue running.

### 2. APC-based CONTEXT.Rip redirect (no NtSetContextThread)

A special user APC (flag=1) is queued on the frozen thread via NtQueueApcThreadEx2. The APC
routine is an 8-byte position-independent stub:

```
49 89 89 F8 00 00 00    mov [r9+0xF8], rcx
C3                      ret
```

When the APC fires, the kernel passes:
- RCX = SysArg1 (payload address)
- R9 = pointer to the CONTEXT structure

The stub writes RCX into [R9+0xF8] (the CONTEXT.Rip field). NtContinueEx then restores the
modified CONTEXT, redirecting execution to the payload in the mapped section. This eliminates
the need for NtSetContextThread, so the SetContextThread ETW-TI event does not fire.

### 3. Handle-close implicit resume via object rundown

Rather than calling an explicit thaw API, the ThreadStateChange handle is closed with NtClose.
When the last reference on the object drops, the kernel's object rundown routine automatically
thaws the thread. The thread resumes, the queued special user APC fires immediately, and the
redirect stub takes effect. Resume through object rundown may differ from explicit thaw in
ETW-TI event attribution.

### Payload delivery

A pagefile-backed section (SEC_COMMIT) is created. An RW view is mapped locally, the redirect
stub and payload are written to the local view, the local view is unmapped, and an RX view is
mapped into the target process. No NtAllocateVirtualMemory or NtWriteVirtualMemory calls cross
the process boundary.

### Resolution and dispatch

All module and export resolution uses PEB walk with DJB2 hashing, leaving zero string residue
in the object file. All 9 NT syscalls are dispatched through Hell's Hall SSN resolution with
indirect syscall gadgets and return-address spoofing.

## Usage

Arguments:

| Position | Type   | Description      |
|----------|--------|------------------|
| 1        | int    | Target PID       |
| 2        | binary | Shellcode payload |

Cobalt Strike (inline-execute with aggressor):

```
$handle = openf("payload.bin");
$payload = readb($handle, -1);
closef($handle);

bof_pack($bid, "ib", $pid, $payload);
beacon_inline_execute($bid, readbof("thread_state_warp.x64.o"), "go", bof_pack($bid, "ib", $pid, $payload));
```

COFFLoader64:

```
COFFLoader64.exe go thread_state_warp.x64.o <pid> <shellcode_file>
```

cli4bofs:

```
cli4bofs exec thread_state_warp.x64.o <pid> <shellcode_file>
```

Running with no arguments on either loader produces the error message `no args` and exits
cleanly (exit code 0, no crash).

## Build requirements

- MinGW-w64 x86_64 cross compiler (x86_64-w64-mingw32-gcc)
- GNU objcopy (for `--strip-unneeded`)
- GNU Make

Build:

```
make
```

Verify OPSEC properties:

```
make verify
```

Output is a single COFF object: `thread_state_warp.x64.o` (approximately 4.5 KB).

## Supported Windows versions

- Windows 10 20H1 (build 19041) and later
- Windows 11 (all builds)
- x64 only

The ThreadStateChange APIs (NtCreateThreadStateChange, NtChangeThreadState) were introduced
in Windows 10 20H1. The BOF will fail at the syscall resolution stage on earlier builds.

## OPSEC profile

### ETW-TI kernel events generated

| Event              | Triggering call           | Notes                                                      |
|--------------------|---------------------------|------------------------------------------------------------|
| MapViewRemote      | NtMapViewOfSection (step 8) | Fires when the RX view is mapped into the target process |
| QueueApcThread     | NtQueueApcThreadEx2 (step 9) | ID 4; fires when the special user APC is queued          |

Events that do NOT fire (and why):

| Event              | Why absent                                                                      |
|--------------------|---------------------------------------------------------------------------------|
| ALLOCVM_REMOTE     | No NtAllocateVirtualMemory on the remote process; payload delivered via section |
| WRITEVM_REMOTE     | No NtWriteVirtualMemory; payload written to local RW view only                 |
| PROTECTEXECVM      | Section mapped directly as RX; no protection change required                   |
| SetContextThread   | CONTEXT modified via APC stub, not NtSetContextThread                          |
| SuspendResumeThread | Scheduler-level freeze via PsFreezeThread, not PspSuspendThread               |

Total ETW-TI event count: 2 (MapViewRemote + QueueApcThread).

### Minifilter IRPs generated

None. The BOF performs no file I/O operations.

### Kernel callbacks triggered

| Callback             | Trigger                                              | Access mask |
|----------------------|------------------------------------------------------|-------------|
| ObRegisterCallbacks  | Process handle open (NtOpenProcess)                  | 0x0408      |
| ObRegisterCallbacks  | Thread handle open (NtGetNextThread)                 | 0x0014      |

No PsSetCreateProcessNotifyRoutine callbacks fire (no process creation).
No PsSetCreateThreadNotifyRoutine callbacks fire (no thread creation).

### Handle access masks

| Object             | Mask   | Rights                                            |
|--------------------|--------|---------------------------------------------------|
| Process            | 0x0408 | PROCESS_VM_OPERATION, PROCESS_QUERY_INFORMATION   |
| Thread             | 0x0014 | THREAD_SET_CONTEXT, THREAD_ALERT                  |
| ThreadStateChange  | 0x0001 | THREAD_STATE_CHANGE_STATE                         |
| Section            | 0x000E | SECTION_MAP_READ, SECTION_MAP_WRITE, SECTION_MAP_EXECUTE |

PROCESS_VM_WRITE is not requested. PROCESS_ALL_ACCESS is not requested.

### User-mode hook status

All 9 NT syscalls dispatched via Hell's Hall indirect syscalls through a legitimate ntdll
`syscall; ret` gadget. Return addresses are spoofed to point within ntdll code. No ntdll
inline hooks are hit. No DFR symbols (`NTDLL$NtXxx`) in the COFF object.

### .rdata contents

The object file's .rdata section contains only:
- Short error codes: e1 through e9
- Status strings: "no args", "bad pid", "no payload", "too large", "resolve", "gadget", "module"
- Output format string: "ok pid=%u sc=%u"
- The 8-byte redirect stub machine code

No API names, DLL names, or descriptive strings are present.

### Known detection surfaces

The following detection logic could match this BOF's behavior:

- **QueueApcThread ETW-TI correlation**: Rules that correlate a MapViewRemote event followed
  by a QueueApcThread event on the same target process within a short window would match the
  two kernel events this BOF generates.

- **Special user APC flag**: The flag value 0x01 (QUEUE_USER_APC_FLAGS_SPECIAL_USER_APC) in the
  NtQueueApcThreadEx2 call is uncommon in legitimate software. Rules specifically monitoring
  for this flag value would match.

- **ThreadStateChange API heuristics**: NtCreateThreadStateChange and NtChangeThreadState are
  rarely used by legitimate applications. Behavioral heuristics that flag usage of these APIs
  in combination with cross-process handle operations would match.

- **Process handle access mask**: The combination PROCESS_VM_OPERATION + PROCESS_QUERY_INFORMATION
  (0x0408) on a cross-process handle open is a signal for ObRegisterCallbacks rules, though it
  is a lower signal than masks that include PROCESS_VM_WRITE.

- **Unbacked executable memory (structural to all BOFs)**: The BOF's own code runs in MEM_PRIVATE
  memory on the beacon's heap. Memory scanners (Moneta, Patriot, vmemscan) will flag this as
  unbacked executable memory. This is a structural property of all BOFs and cannot be avoided
  at the BOF level.

- **Mapped section in target**: The payload section in the target process is MEM_MAPPED (not
  MEM_PRIVATE), which is less anomalous than NtAllocateVirtualMemory allocations, but scanners
  that check for executable mapped sections without a backing file on disk would flag it.

- **Kernel ETW call stack collection (Elastic)**: Collects the call stack at the kernel
  boundary. This is a kernel-level mechanism; user-mode return-address spoofing does not
  affect it. The heap-based return address from the BOF's code would be visible in the
  kernel-collected stack.


## Disclaimer

This tool is provided for authorized red-team engagements and security research only. Unauthorized use against systems you do not own or have explicit written permission to test is prohibited. The author assumes no responsibility for misuse or damage caused by this software.

## License

MIT, see [LICENSE](LICENSE).
