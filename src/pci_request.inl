// The PCI control object can also be a stack base. Require positive PDO
// identity before even calling a PDO-only property routine.
static BOOLEAN EgPciBusChild(PDRIVER_OBJECT Owner, PDEVICE_OBJECT Dev) {
    return Owner && Dev && Dev->DriverObject == Owner &&
           (Dev->Flags & DO_BUS_ENUMERATED_DEVICE) != 0;
}

static BOOLEAN EgPciCanSubmit(PDRIVER_OBJECT Owner, PDEVICE_OBJECT Dev) {
    return EgPciBusChild(Owner, Dev) && !(Dev->Flags & DO_DEVICE_INITIALIZING) &&
           !InterlockedCompareExchange(&g_Unloading, 0, 0);
}

// The enumerator owns Dev. A successful return transfers one extra reference
// on the validated stack top, even when top == Dev.
static PDEVICE_OBJECT EgPciAcquireTarget(PDRIVER_OBJECT Owner, PDEVICE_OBJECT Dev) {
    if (KeGetCurrentIrql() != PASSIVE_LEVEL || KeAreAllApcsDisabled() ||
        !PsIsSystemThread(PsGetCurrentThread()) || !EgPciCanSubmit(Owner, Dev)) return NULL;
    PDEVICE_OBJECT top = IoGetAttachedDeviceReference(Dev);
    if (!top) return NULL;
    PDEVICE_OBJECT base = IoGetDeviceAttachmentBaseRef(top);
    BOOLEAN same = base == Dev;
    if (base) ObDereferenceObject(base);
    GUID bus = {};
    ULONG bytes = 0, state = 0;
    DEVPROPTYPE type = 0;
    if (!same || IoGetDeviceProperty(Dev, DevicePropertyBusTypeGuid, sizeof(bus), &bus,
                                     &bytes) != STATUS_SUCCESS ||
        bytes != sizeof(bus) || !IsEqualGUID(bus, GUID_BUS_TYPE_PCI) ||
        IoGetDevicePropertyData(Dev, &DEVPKEY_Device_DevNodeStatus, 0, 0,
                                sizeof(state), &state, &bytes, &type) != STATUS_SUCCESS ||
        bytes != sizeof(state) || type != DEVPROP_TYPE_UINT32 ||
        (state & (DN_STARTED | DN_HAS_PROBLEM | DN_WILL_BE_REMOVED)) != DN_STARTED ||
        !EgPciCanSubmit(Owner, Dev)) {
        ObDereferenceObject(top);
        return NULL;
    }
    // Stack topology may change while a PnP property query is running.
    PDEVICE_OBJECT currentTop = IoGetAttachedDeviceReference(Dev);
    same = currentTop == top;
    if (currentTop) ObDereferenceObject(currentTop);
    if (same) return top;
    ObDereferenceObject(top);
    return NULL;
}

// Both reads repeat the full eligibility check. No arbitrary offsets or writes.
static NTSTATUS EgPciReadConfigIrp(PDRIVER_OBJECT Owner, PDEVICE_OBJECT Dev,
                                   PUCHAR Buffer, ULONG Length) {
    if (!Buffer || (Length != 256 && Length != 4096)) return STATUS_INVALID_PARAMETER;
    PDEVICE_OBJECT target = EgPciAcquireTarget(Owner, Dev);
    if (!target) return STATUS_INVALID_DEVICE_STATE;
    RtlZeroMemory(Buffer, Length);
    KEVENT event;
    IO_STATUS_BLOCK iosb = {};
    iosb.Status = STATUS_NOT_SUPPORTED;
    KeInitializeEvent(&event, NotificationEvent, FALSE);
    PIRP irp = IoBuildSynchronousFsdRequest(IRP_MJ_PNP, target, NULL, 0, NULL, &event, &iosb);
    if (!irp) {
        ObDereferenceObject(target);
        return STATUS_INSUFFICIENT_RESOURCES;
    }
    PIO_STACK_LOCATION stack = IoGetNextIrpStackLocation(irp);
    stack->MinorFunction = IRP_MN_READ_CONFIG;
    stack->Parameters.ReadWriteConfig.WhichSpace = PCI_WHICHSPACE_CONFIG;
    stack->Parameters.ReadWriteConfig.Buffer = Buffer;
    stack->Parameters.ReadWriteConfig.Offset = 0;
    stack->Parameters.ReadWriteConfig.Length = Length;
    irp->IoStatus.Status = STATUS_NOT_SUPPORTED;
    irp->IoStatus.Information = 0;
    NTSTATUS status = IoCallDriver(target, irp);
    // The target, buffer and completion event must outlive any pending IRP.
    if (status == STATUS_PENDING) {
        KeWaitForSingleObject(&event, Executive, KernelMode, FALSE, NULL);
        status = iosb.Status;
    }
    ObDereferenceObject(target);
    if (!NT_SUCCESS(status)) return status;
    if (iosb.Status != STATUS_SUCCESS || iosb.Information != Length ||
        (Buffer[0] == 0xff && Buffer[1] == 0xff) || !(Buffer[0] | Buffer[1]))
        return STATUS_DATA_ERROR;
    return STATUS_SUCCESS;
}

enum EG_DSN_STATE { EgDsnUnknown, EgDsnAbsent, EgDsnPresent };

// Next is an absolute DWORD-aligned offset. Only the explicit end of a
// valid chain establishes absence. A malformed list is inconclusive.
static EG_DSN_STATE EgPciDsnState(const UCHAR *Ext, ULONG Length) {
    if (!Ext || Length != 4096) return EgDsnUnknown;
    UCHAR seen[128] = {};
    ULONG off = 0x100;
    for (;;) {
        if ((off & 3) || off < 0x100 || off > Length - 4) return EgDsnUnknown;
        ULONG idx = off >> 5;
        UCHAR bit = (UCHAR)(1u << ((off >> 2) & 7u));
        if (seen[idx] & bit) return EgDsnUnknown;
        seen[idx] |= bit;
        USHORT id = (USHORT)(Ext[off] | (Ext[off + 1] << 8));
        USHORT nextVer = (USHORT)(Ext[off + 2] | (Ext[off + 3] << 8));
        if (!id || id == 0xffff || !(nextVer & 15)) return EgDsnUnknown;
        if (id == 3) return off <= Length - 12 ? EgDsnPresent : EgDsnUnknown;
        off = nextVer >> 4;
        if (!off) return EgDsnAbsent;
    }
}
