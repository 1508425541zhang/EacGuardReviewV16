#define NOMINMAX
#include <windows.h>
#include <cstdio>
#include <cstring>
#include "../game/integrity16.hpp"

int main(int argc,char** argv) {
    HMODULE dll{};
    const bool alternate=argc>=2 && std::strcmp(argv[1],"alternate")==0;
    if (argc>=2 && (alternate || std::strcmp(argv[1],"load")==0)) {
        wchar_t path[32768]{};
        DWORD n=GetModuleFileNameW(nullptr,path,_countof(path));
        if (!n || n>=_countof(path)) return 2;
        std::wstring name(path);
        name.resize(name.rfind(L'\\')+1);
        name+=L"plugins\\fixture.dll";
        dll=LoadLibraryExW(name.c_str(),nullptr,
            LOAD_LIBRARY_SEARCH_DLL_LOAD_DIR|LOAD_LIBRARY_SEARCH_SYSTEM32);
        if (!dll || !GetProcAddress(dll,"RelocatedFixture")) return 3;
        // The replacement fixture is independently compiled with a different
        // function body. Assert the changed code, not only a new timestamp.
        auto symbol=GetProcAddress(dll,"FixtureValue");
        int (*value)(){};
        static_assert(sizeof(value)==sizeof(symbol));
        std::memcpy(&value,&symbol,sizeof(value));
        if (!value || value()!=(alternate?17:16)) return 7;
    }
    auto r=eg16::VerifyGameIntegrity();
    if (argc==3 && std::strcmp(argv[2],"discard-pin")==0) {
        if (!SetEnvironmentVariableW(L"EG_GAME_MANIFEST_SHA256",nullptr)) return 5;
        const auto next=eg16::VerifyGameIntegrity();
        if (r.verdict!=next.verdict || r.detail!=next.detail) return 6;
        r=next;
    }
    if (dll && (!FreeLibrary(dll) || GetModuleHandleW(L"fixture.dll"))) return 4;
    const auto v = r.verdict==eg16::Verdict::verified ? "verified" :
        r.verdict==eg16::Verdict::mismatch ? "mismatch" : "incomplete";
    char detail[1600]{};
    WideCharToMultiByte(CP_UTF8,0,r.detail.c_str(),-1,detail,sizeof(detail),nullptr,nullptr);
    std::printf("%s %u %u %u %s\n",v,r.files,r.modules,r.sections,detail);
    return 0;
}
