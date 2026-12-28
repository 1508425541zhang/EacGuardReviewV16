static BOOLEAN EgPciVendorIsVirtual(USHORT Vendor) {
    switch (Vendor) {
    case 0x1234: case 0x1AF4: case 0x1B36: case 0x80EE:
    case 0x15AD: case 0x1414:
        return TRUE;
    default:
        return FALSE;
    }
}

static BOOLEAN EgPciVendorIsFpga(USHORT Vendor) {
    return Vendor == 0x10EE || Vendor == 0x1172 || Vendor == 0x1204;
}

static VOID EgPciParsePcieCap(const UCHAR *Cfg, ULONG CfgLen, BOOLEAN *HasPcie,
                              UCHAR *MaxSpeed, UCHAR *MaxWidth,
                              UCHAR *NegSpeed, UCHAR *NegWidth) {
    UCHAR ptr;
    ULONG guard;
    if (HasPcie) *HasPcie = FALSE;
    if (MaxSpeed) *MaxSpeed = 0;
    if (MaxWidth) *MaxWidth = 0;
    if (NegSpeed) *NegSpeed = 0;
    if (NegWidth) *NegWidth = 0;
    if (!Cfg || CfgLen < 64 || !(Cfg[6] & 0x10)) return;
    ptr = (UCHAR)(Cfg[0x34] & 0xFC);
    for (guard = 0; guard < 48 && ptr >= 0x40; guard++) {
        if ((ULONG)ptr + 2 > CfgLen) break;
        if (Cfg[ptr] == 0x10) {
            if (HasPcie) *HasPcie = TRUE;
            if ((ULONG)ptr + 0x14 <= CfgLen) {
                if (MaxSpeed) *MaxSpeed = (UCHAR)(Cfg[ptr + 0x0C] & 0x0F);
                if (MaxWidth) *MaxWidth = (UCHAR)(((Cfg[ptr + 0x0C] >> 4) |
                    (Cfg[ptr + 0x0D] << 4)) & 0x3F);
                if (NegSpeed) *NegSpeed = (UCHAR)(Cfg[ptr + 0x12] & 0x0F);
                if (NegWidth) *NegWidth = (UCHAR)(((Cfg[ptr + 0x12] >> 4) |
                    (Cfg[ptr + 0x13] << 4)) & 0x3F);
            }
            return;
        }
        ptr = (UCHAR)(Cfg[ptr + 1] & 0xFC);
        if (!ptr) break;
    }
}

#include "pci_request.inl"

static VOID EgPciDeviceLabel(PDEVICE_OBJECT Device, WCHAR *Out, ULONG OutChars) {
    DECLSPEC_ALIGN(8) UCHAR buf[512];
    POBJECT_NAME_INFORMATION nameInfo = (POBJECT_NAME_INFORMATION)buf;
    ULONG ret = 0;
    if (!Out || OutChars == 0) return;
    Out[0] = 0;
    if (!Device) return;
    RtlZeroMemory(buf, sizeof(buf));
    if (NT_SUCCESS(ObQueryNameString(Device, nameInfo, sizeof(buf), &ret)) &&
        ret >= sizeof(*nameInfo) && ret <= sizeof(buf) &&
        EgValidReturnedName(buf, ret, &nameInfo->Name)) {
        ULONG chars = nameInfo->Name.Length / sizeof(WCHAR);
        RtlStringCchCopyNW(Out, OutChars, nameInfo->Name.Buffer, chars);
    }
    if (!Out[0]) RtlStringCchCopyW(Out, OutChars, L"PCI device");
}

// ActualNumberDeviceObjects reports total demand even on a partial fill.
static ULONG EgDeviceListEntries(NTSTATUS Status, ULONG Capacity, ULONG Actual) {
    if (!NT_SUCCESS(Status) && Status != STATUS_BUFFER_TOO_SMALL) return 0;
    return Actual < Capacity ? Actual : Capacity;
}

VOID EgCheckPciDevices(EG_REPORT *Report) {
    UNICODE_STRING pciName;
    PDRIVER_OBJECT pciDriver = NULL;
    PDEVICE_OBJECT *devices = NULL;
    ULONG needed = 0, actual = 0, i;
    ULONG deviceCount = 0, suspicious = 0, reported = 0, virtualReported = 0;
    ULONG pcieFlags = 0, unavailable = 0, partial = 0, retries = 0;
    PUCHAR ext = NULL, cfg = NULL;
    NTSTATUS st;
    if (!Report) return;
    if (KeGetCurrentIrql() != PASSIVE_LEVEL) return;
    if (KeAreAllApcsDisabled() || !PsIsSystemThread(PsGetCurrentThread())) {
        EgIncompleteSnapshot(Report, L"PCI scan context", 0);
        return;
    }
    RtlInitUnicodeString(&pciName, L"\\Driver\\pci");
    st = ObReferenceObjectByName(&pciName, OBJ_CASE_INSENSITIVE | OBJ_KERNEL_HANDLE,
                                 NULL, 0, *IoDriverObjectType, KernelMode, NULL, (PVOID *)&pciDriver);
    if (!NT_SUCCESS(st) || !pciDriver) {
        EgIncompleteSnapshot(Report, L"PCI driver", 0);
        EgDmaPcieUpdate(0, 0, 0);
        return;
    }
    st = IoEnumerateDeviceObjectList(pciDriver, NULL, 0, &needed);
    // A partial enumeration owns references too. Drop each one before retrying
    // the larger snapshot and never index the allocated list by total demand.
    while ((st == STATUS_SUCCESS || st == STATUS_BUFFER_TOO_SMALL) &&
           needed && needed <= 65536 && retries++ < 3) {
        ULONG demand = 0;
        devices = (PDEVICE_OBJECT *)EgAlloc((SIZE_T)needed * sizeof(*devices), EG_TAG_TEMP);
        if (!devices) break;
        st = IoEnumerateDeviceObjectList(pciDriver, devices, needed * sizeof(*devices), &demand);
        actual = EgDeviceListEntries(st, needed, demand);
        if (st == STATUS_SUCCESS && demand <= needed) break;
        for (i = 0; i < actual; ++i) if (devices[i]) ObDereferenceObject(devices[i]);
        EgFree(devices);
        devices = NULL;
        actual = 0;
        if (st != STATUS_BUFFER_TOO_SMALL || demand <= needed) break;
        needed = demand;
    }
    if (devices && actual) cfg = (PUCHAR)EgAlloc(256, EG_TAG_TEMP);
    if (cfg) {
        for (i = 0; i < actual; i++) {
            PDEVICE_OBJECT dev = devices[i];
            UCHAR headerType, baseClass, subClass;
            UCHAR maxSpeed = 0, maxWidth = 0, negSpeed = 0, negWidth = 0;
            USHORT vendor, device, command;
            WCHAR label[96];
            BOOLEAN hasPcie = FALSE;
            BOOLEAN fpga, virtualDev, unclassified, bme, extRead = FALSE, hasDsn = FALSE;
            if (InterlockedCompareExchange(&g_Unloading, 0, 0)) {
                ++unavailable;
                break;
            }
            if (!EgPciBusChild(pciDriver, dev)) continue;
            if (EgPciReadConfigIrp(pciDriver, dev, cfg, 256) != STATUS_SUCCESS) {
                ++unavailable;
                continue;
            }
            headerType = (UCHAR)(cfg[0x0E] & 0x7F);
            if (headerType != 0) continue; // only PCIe endpoint functions
            deviceCount++;
            vendor = (USHORT)(cfg[0] | (cfg[1] << 8));
            device = (USHORT)(cfg[2] | (cfg[3] << 8));
            command = (USHORT)(cfg[4] | (cfg[5] << 8));
            baseClass = cfg[0x0B];
            subClass = cfg[0x0A];
            bme = (command & 0x0004) != 0;
            fpga = EgPciVendorIsFpga(vendor);
            virtualDev = EgPciVendorIsVirtual(vendor);
            unclassified = (baseClass == 0x00 || baseClass == 0xFF);
            EgPciParsePcieCap(cfg, 256, &hasPcie, &maxSpeed, &maxWidth,
                              &negSpeed, &negWidth);
            EgPciDeviceLabel(dev, label, RTL_NUMBER_OF(label));

            if (virtualDev) {
                if (virtualReported < 4) {
                    WCHAR detail[EAC_DETAIL_CHARS];
                    RtlStringCchPrintfW(detail, RTL_NUMBER_OF(detail),
                        L"%s VID=0x%04x DID=0x%04x class=0x%02x (virtual PCI device)",
                        label, vendor, device, baseClass);
                    EgAddFinding(Report, EacFindingPciDevice, EacSeverityLow,
                                 0, 0, 0, 0, L"PCI virtual", detail);
                    virtualReported++;
                }
                continue;
            }

            if (!bme || !(fpga || unclassified)) continue;

            if (!ext) ext = (PUCHAR)EgAlloc(4096, EG_TAG_TEMP);
            if (ext && EgPciReadConfigIrp(pciDriver, dev, ext, 4096) == STATUS_SUCCESS &&
                RtlCompareMemory(cfg, ext, 4) == 4 && cfg[0x0e] == ext[0x0e] &&
                RtlCompareMemory(cfg + 8, ext + 8, 4) == 4) {
                const EG_DSN_STATE dsn = EgPciDsnState(ext, 4096);
                extRead = dsn != EgDsnUnknown;
                hasDsn = dsn == EgDsnPresent;
            }
            if (!extRead) ++partial;
            pcieFlags |= EAC_DMA_FLAG_PCIE_ANOMALY;
            if (fpga) pcieFlags |= EAC_DMA_FLAG_PCIE_FPGA_CANDIDATE;
            if (unclassified) pcieFlags |= EAC_DMA_FLAG_PCIE_UNCLASSIFIED;
            if (extRead && !hasDsn) pcieFlags |= EAC_DMA_FLAG_PCIE_NO_DSN;
            suspicious++;
            if (reported < 16) {
                WCHAR detail[EAC_DETAIL_CHARS];
                ULONG barCount = 0, bi;
                for (bi = 0; bi < 6; bi++) {
                    ULONG boff = 0x10 + bi * 4;
                    ULONG bar = (ULONG)cfg[boff] | ((ULONG)cfg[boff + 1] << 8) |
                                ((ULONG)cfg[boff + 2] << 16) | ((ULONG)cfg[boff + 3] << 24);
                    if (bar == 0) continue;
                    barCount++;
                    if (!(bar & 1) && ((bar & 0x6) == 0x4) && bi + 1 < 6) bi++;
                }
                RtlStringCchPrintfW(detail, RTL_NUMBER_OF(detail),
                    L"%s VID=0x%04x DID=0x%04x class=%02x:%02x BME=1 FPGA=%u DSN=%s PCIe=%u BAR=%u Lnk=%u/%u",
                    label, vendor, device, baseClass, subClass,
                    fpga ? 1u : 0u, extRead ? (hasDsn ? L"yes" : L"no") : L"unknown",
                    hasPcie ? 1u : 0u, barCount, negSpeed, negWidth);
                EgAddFinding(Report, EacFindingPcieAnomaly,
                             (fpga || (extRead && !hasDsn)) ? EacSeverityMedium : EacSeverityLow,
                             0, 0, 0, 0, L"PCI DMA candidate", detail);
                reported++;
            }
        }
        if (ext) EgFree(ext);
        EgFree(cfg);
        if (unavailable || partial) {
            WCHAR detail[EAC_DETAIL_CHARS];
            RtlStringCchPrintfW(detail, RTL_NUMBER_OF(detail),
                L"Incomplete PCI snapshot: unavailable PDOs=%u, unknown extended data=%u",
                unavailable, partial);
            EgAddFinding(Report, EacFindingInfo, EacSeverityLow, 0, 0, 0, 0, L"PCI scan", detail);
        }
    } else {
        EgIncompleteSnapshot(Report, L"PCI enumeration", 0);
    }
    for (i = 0; i < actual; i++) {
        if (devices[i]) ObDereferenceObject(devices[i]);
    }
    EgFree(devices);
    ObDereferenceObject(pciDriver);
    EgDmaPcieUpdate(deviceCount, suspicious, pcieFlags);
}
