// Exercise production layout and hashing helpers with local buffers only.
// The real host test links the normal translation unit separately.
#include "../game/integrity16.cpp"
#include <cstdio>

namespace eg16 {
struct Sample {
    Bytes bytes;
    bool read(DWORD off,void* out,DWORD n) const {
        if (off>=bytes.size() || n>bytes.size()-off) return false;
        std::memcpy(out,bytes.data()+off,n);
        return true;
    }
};
int testSamples() {
    Provider p;
    Bytes disk(2*chunk+17,0x42);
    Sample live{disk};
    if (checkCode(p,disk,0,live)!=Verdict::verified) return 1;
    for (DWORD at:std::array<DWORD,4>{0,chunk-1,chunk,2*chunk+16}) {
        live.bytes[at]^=1;
        if (checkCode(p,disk,0,live)!=Verdict::mismatch) return 2;
        live.bytes[at]^=1;
    }
    live.bytes.pop_back();
    if (checkCode(p,disk,0,live)!=Verdict::incomplete) return 3;
    // The standalone DLL includes a real relocated absolute pointer.
    File file;
    if (!file.open(L"plugins\\fixture.dll")) return 4;
    constexpr auto flags=LOAD_LIBRARY_SEARCH_APPLICATION_DIR|LOAD_LIBRARY_SEARCH_SYSTEM32;
    Hold hold(LoadLibraryExW(L"plugins\\fixture.dll",nullptr,flags));
    CurrentImage mapped;
    ImageLayout layout;
    if (!hold || !mapped.attach(hold.get()) || !layout.parse(file,mapped)) return 5;
    for (const auto& s:layout.sections) {
        if (std::memcmp(s.Name,".xrel",6)) continue;
        if (!(s.Characteristics&IMAGE_SCN_MEM_EXECUTE) ||
            !std::binary_search(layout.fixups.begin(),layout.fixups.end(),s.VirtualAddress)) return 6;
        Bytes expected;
        if (!layout.expectedCode(file,s,mapped.base,expected) ||
            checkCode(p,expected,s.VirtualAddress,mapped)!=Verdict::verified) return 7;
        const auto other=mapped.base+0x10000ull;
        if (!layout.expectedCode(file,s,other,expected) ||
            checkCode(p,expected,s.VirtualAddress,mapped)!=Verdict::mismatch) return 8;
        auto bad=s;
        bad.Misc.VirtualSize=4;
        if (layout.expectedCode(file,bad,mapped.base,expected)) return 9;
        bad=s;
        bad.Characteristics|=IMAGE_SCN_MEM_WRITE;
        if (layout.expectedCode(file,bad,mapped.base,expected)) return 10;
        std::puts("PASS direct SHA-256, four single-byte edits, truncated read, real DIR64 relocation, different base, split fixup, mutable section");
        return 0;
    }
    return 11;
}
}
int main() { return eg16::testSamples(); }
