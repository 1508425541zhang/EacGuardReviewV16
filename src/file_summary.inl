// Independent of the filter-port consumer. Called while holding g_FltEventLock.
static ULONG g_BlockCounts[3] = {};

static VOID EgCountBlockedFile(ULONG Operation, ULONG Blocked) {
    if (Blocked && Operation >= 1 && Operation <= 3 && g_BlockCounts[Operation - 1] != MAXULONG)
        ++g_BlockCounts[Operation - 1];
}

// A denied attempt says nothing about whether a file was modified. Keep
// existing findings and diagnostics first. A full report defers these counts.
static VOID EgAppendBlockedFileFinding(EAC_SCAN_OUTPUT *Out) {
    if (!g_FltLockInit || !Out || Out->FindingCount >= EAC_MAX_FINDINGS) return;
    KIRQL previous;
    ULONG counts[3];
    KeAcquireSpinLock(&g_FltEventLock, &previous);
    for (ULONG i = 0; i < 3; ++i) {
        counts[i] = g_BlockCounts[i];
        g_BlockCounts[i] = 0;
    }
    KeReleaseSpinLock(&g_FltEventLock, previous);
    if (!(counts[0] || counts[1] || counts[2])) return;
    EG_REPORT report = {};
    report.Out = Out;
    WCHAR detail[EAC_DETAIL_CHARS] = {};
    RtlStringCchPrintfW(detail, RTL_NUMBER_OF(detail),
        L"Denied file operations: open=%u write=%u metadata=%u", counts[0], counts[1], counts[2]);
    EgAddFinding(&report, EacFindingFileTamper, EacSeverityLow, 0, 0, 0, 0,
                 L"file protection", detail);
}
