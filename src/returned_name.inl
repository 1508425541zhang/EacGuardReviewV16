// Object names must fit the bytes actually returned, not just the allocation.
static BOOLEAN EgValidReturnedName(const UCHAR *Buffer, ULONG Bytes, const UNICODE_STRING *Name) {
    if (!Buffer || !Name || !Name->Buffer || !Name->Length ||
        Name->Length > Name->MaximumLength || (Name->Length % sizeof(WCHAR))) return FALSE;
    ULONG_PTR start = (ULONG_PTR)Buffer, ptr = (ULONG_PTR)Name->Buffer;
    if (ptr < start || ptr % sizeof(WCHAR) || ptr - start > Bytes ||
        Name->Length > Bytes - (ptr - start)) return FALSE;
    for (USHORT i = 0; i < Name->Length / sizeof(WCHAR); ++i)
        if (Name->Buffer[i] == 0) return FALSE;
    return TRUE;
}

