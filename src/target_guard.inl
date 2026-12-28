// Resolve in the caller's context, before dispatching to a system worker.
// The resulting reference belongs to the caller. No process handle, memory
// contents or other authority is returned to the client.
static NTSTATUS EgReferenceAllowedTarget(ULONG pid, ACCESS_MASK required, PEPROCESS *result) {
    *result = NULL;
    if (pid <= 4) return STATUS_INVALID_CID;
    PEPROCESS process = NULL;
    NTSTATUS st = PsLookupProcessByProcessId((HANDLE)(ULONG_PTR)pid, &process);
    if (!NT_SUCCESS(st)) return st;
    if (PsGetProcessExitStatus(process) != STATUS_PENDING) {
        st = STATUS_PROCESS_IS_TERMINATING;
    } else if (process != PsGetCurrentProcess()) {
        HANDLE check = NULL;
        st = ObOpenObjectByPointer(process, OBJ_KERNEL_HANDLE | OBJ_FORCE_ACCESS_CHECK,
                                   NULL, required, *PsProcessType, KernelMode, &check);
        if (NT_SUCCESS(st)) {
            // Object callbacks can reduce the access mask on an otherwise successful open.
            PUBLIC_OBJECT_BASIC_INFORMATION info = {};
            ULONG bytes = 0;
            st = ZwQueryObject(check, ObjectBasicInformation, &info, sizeof(info), &bytes);
            ZwClose(check);
            if (NT_SUCCESS(st) && (bytes < sizeof(info) || (info.GrantedAccess & required) != required))
                st = STATUS_ACCESS_DENIED;
        }
    }
    if (!NT_SUCCESS(st)) {
        ObDereferenceObject(process);
        return st;
    }
    *result = process;
    return STATUS_SUCCESS;
}

static NTSTATUS EgBindGame(ULONG pid, ULONG flags) {
    const BOOLEAN follow = (flags & EAC_PROTECT_FLAG_AUTO_FOLLOW) != 0;
    PEPROCESS target = NULL;
    NTSTATUS st = STATUS_SUCCESS;
    if (EgAuthIsRevoked()) return STATUS_ACCESS_DENIED;
    if (pid) {
        st = EgReferenceAllowedTarget(pid, PROCESS_QUERY_INFORMATION | PROCESS_SET_INFORMATION, &target);
        if (!NT_SUCCESS(st)) return st;
    }
    if (pid || follow) {
        BOOLEAN enabled = FALSE, capable = FALSE;
        if (!(flags & EAC_PROTECT_FLAG_ALLOW_UNSECURE_BOOT) &&
            (!EgQuerySecureBootState(&enabled, &capable) || !enabled))
            st = STATUS_ACCESS_DENIED;
        if (NT_SUCCESS(st) && (flags & EAC_PROTECT_FLAG_REQUIRE_TPM)) {
            EG_TPM_INFO tpm = {};
            EgQueryTpmInfo(&tpm);
            if (!tpm.Present) st = STATUS_ACCESS_DENIED;
        }
    }
    // Keep slow firmware queries out of process exit synchronization.
    if (NT_SUCCESS(st) && target) st = PsAcquireProcessExitSynchronization(target);
    if (NT_SUCCESS(st)) {
        if (target && PsGetProcessExitStatus(target) != STATUS_PENDING)
            st = STATUS_PROCESS_IS_TERMINATING;
        else if (!EgAuthSetTarget((LONG)pid, follow))
            st = STATUS_ACCESS_DENIED;
        if (target) PsReleaseProcessExitSynchronization(target);
    }
    if (target) ObDereferenceObject(target);
    return st;
}

static BOOLEAN EgTargetStillActive(PEPROCESS target, ULONG pid) {
    return target && (ULONG)(ULONG_PTR)PsGetProcessId(target) == pid &&
           PsGetProcessExitStatus(target) == STATUS_PENDING;
}
