#ifndef NOMINMAX
#define NOMINMAX
#endif
#include "integrity16.hpp"
#include <windows.h>
#include <psapi.h>
#include <bcrypt.h>
#include <algorithm>
#include <array>
#include <cstdint>
#include <cstring>
#include <functional>
#include <map>
#include <memory>
#include <string_view>
#include <type_traits>
#include <vector>

#pragma comment(lib, "bcrypt.lib")
#pragma comment(lib, "psapi.lib")

namespace eg16 {
namespace {
using std::wstring;
using std::wstring_view;
using Bytes = std::vector<BYTE>;
using Digest = std::array<BYTE,32>;
using U64 = std::uint64_t;
constexpr DWORD maxPath = 32768;
constexpr DWORD maxModules = 4096;
constexpr DWORD maxEntries = 512;
constexpr U64 maxFile = 512ull<<20;
constexpr U64 maxTotal = 2ull<<30;
constexpr DWORD maxSection = 64u<<20;
constexpr DWORD chunk = 64u<<10;

void report(Result& result, Verdict verdict, const wchar_t* text, const wstring& name = {}) {
    if (result.verdict == Verdict::mismatch ||
        (result.verdict == Verdict::incomplete && verdict == Verdict::incomplete)) return;
    result.verdict = verdict;
    result.detail = text;
    if (!name.empty()) result.detail += L" " + name.substr(0,180);
}

int compare(wstring_view a, wstring_view b) {
    return CompareStringOrdinal(a.data(),static_cast<int>(a.size()),
        b.data(),static_cast<int>(b.size()),TRUE);
}
bool same(wstring_view a, wstring_view b) {
    return a.size() == b.size() && compare(a,b) == CSTR_EQUAL;
}
struct Less {
    bool operator()(const wstring& a, const wstring& b) const {
        return compare(a,b) == CSTR_LESS_THAN;
    }
};

struct Provider {
    BCRYPT_ALG_HANDLE alg{};
    Provider() { if (BCryptOpenAlgorithmProvider(&alg,BCRYPT_SHA256_ALGORITHM,nullptr,0)<0) alg=nullptr; }
    ~Provider() { if (alg) BCryptCloseAlgorithmProvider(alg,0); }
    Provider(const Provider&) = delete;
    Provider& operator=(const Provider&) = delete;
};
struct Sha {
    BCRYPT_HASH_HANDLE hash{};
    explicit Sha(Provider& p) {
        if (BCryptCreateHash(p.alg,&hash,nullptr,0,nullptr,0,0)<0) hash=nullptr;
    }
    ~Sha() { if (hash) BCryptDestroyHash(hash); }
    Sha(const Sha&) = delete;
    Sha& operator=(const Sha&) = delete;
    bool add(BYTE* data,DWORD n) { return hash && BCryptHashData(hash,data,n,0)>=0; }
    bool finish(Digest& d) { return hash && BCryptFinishHash(hash,d.data(),32,0)>=0; }
};

// Hold one read-only, non-delete-shared handle through both full file hashing
// and PE comparison. Resolve the opened object as well as the manifest name.
struct File {
    HANDLE handle = INVALID_HANDLE_VALUE;
    U64 size{};
    wstring native;
    File() = default;
    File(const File&) = delete;
    File& operator=(const File&) = delete;
    ~File() { if (handle!=INVALID_HANDLE_VALUE) CloseHandle(handle); }
    bool open(const wstring& path) {
        handle=CreateFileW(path.c_str(),GENERIC_READ,FILE_SHARE_READ,nullptr,OPEN_EXISTING,
            FILE_FLAG_OPEN_REPARSE_POINT,nullptr);
        BY_HANDLE_FILE_INFORMATION info{};
        if (handle==INVALID_HANDLE_VALUE || GetFileType(handle)!=FILE_TYPE_DISK ||
            !GetFileInformationByHandle(handle,&info) ||
            (info.dwFileAttributes&(FILE_ATTRIBUTE_REPARSE_POINT|FILE_ATTRIBUTE_DIRECTORY))) return false;
        size=(static_cast<U64>(info.nFileSizeHigh)<<32)|info.nFileSizeLow;
        native.resize(maxPath);
        const DWORD n=GetFinalPathNameByHandleW(handle,native.data(),maxPath,VOLUME_NAME_NT);
        if (!n || n>=maxPath) return false;
        native.resize(n);
        return true;
    }
    bool read(U64 offset,void* data,DWORD n) const {
        if (offset>size || n>size-offset) return false;
        if (!n) return true;
        LARGE_INTEGER pos{};
        pos.QuadPart=static_cast<LONGLONG>(offset);
        DWORD got{};
        return SetFilePointerEx(handle,pos,nullptr,FILE_BEGIN) &&
               ReadFile(handle,data,n,&got,nullptr) && got==n;
    }
    bool digest(Provider& p, Digest& out) const {
        Sha s(p);
        Bytes buffer(chunk);
        for (U64 off=0;off<size;off+=chunk) {
            DWORD n=static_cast<DWORD>(std::min<U64>(size-off,chunk));
            if (!read(off,buffer.data(),n) || !s.add(buffer.data(),n)) return false;
        }
        return s.finish(out);
    }
};

struct Root {
    wstring local, native, exe;
    bool init() {
        wstring path(maxPath,0);
        const DWORD n=GetModuleFileNameW(nullptr,path.data(),maxPath);
        if (!n || n>=maxPath) return false;
        path.resize(n);
        File image;
        if (!image.open(path)) return false;
        auto cut=path.rfind(L'\\'), sep=image.native.rfind(L'\\');
        if (cut==wstring::npos || sep==wstring::npos) return false;
        local=path.substr(0,cut+1);
        native=image.native.substr(0,sep+1);
        exe=image.native.substr(sep+1);
        return !exe.empty();
    }
    bool open(const wstring& name,File& file) const {
        if (local.size()+name.size()>=maxPath) return false;
        for (auto i=name.find(L'\\');i!=wstring::npos;i=name.find(L'\\',i+1)) {
            const auto dir=local+name.substr(0,i);
            const DWORD attrs=GetFileAttributesW(dir.c_str());
            if (attrs==INVALID_FILE_ATTRIBUTES || !(attrs&FILE_ATTRIBUTE_DIRECTORY) ||
                (attrs&FILE_ATTRIBUTE_REPARSE_POINT)) return false;
        }
        return file.open(local+name) && same(file.native,native+name);
    }
};

bool validName(wstring& name, const Root& root) {
    if (name.empty() || name.size()>1024 || name.find_first_of(L":*?\"<>|")!=wstring::npos) return false;
    for (auto ch:name) if (ch<32 || ch==127) return false;
    std::replace(name.begin(),name.end(),L'/',L'\\');
    for (size_t from=0;;) {
        const auto end=name.find(L'\\',from);
        const auto part=wstring_view(name).substr(from,end-from);
        if (part.empty() || part.front()==L' ' || part.back()==L'.' || part.back()==L' ') return false;
        auto stem=part.substr(0,part.find(L'.'));
        while (!stem.empty() && stem.back()==L' ') stem.remove_suffix(1);
        if (same(stem,L"CON") || same(stem,L"AUX") || same(stem,L"NUL") || same(stem,L"PRN") ||
            same(stem,L"CONIN$") || same(stem,L"CONOUT$") ||
            (stem.size()==4 && (same(stem.substr(0,3),L"COM") || same(stem.substr(0,3),L"LPT")) &&
             wstring_view(L"0123456789¹²³").find(stem[3])!=wstring_view::npos)) return false;
        if (end==wstring::npos) break;
        from=end+1;
    }
    return same(name,root.exe) || (name.size()>4 && same(wstring_view(name).substr(name.size()-4),L".dll"));
}
int nibble(char c) {
    if (c>='0' && c<='9') return c-'0';
    if (c>='A' && c<='F') return c-'A'+10;
    if (c>='a' && c<='f') return c-'a'+10;
    return -1;
}
bool parseDigest(std::string_view hex,Digest& out) {
    if (hex.size()!=64) return false;
    for (size_t j=0;j<out.size();++j) {
        const int hi=nibble(hex[2*j]), lo=nibble(hex[2*j+1]);
        if (hi<0 || lo<0) return false;
        out[j]=static_cast<BYTE>((hi<<4)|lo);
    }
    return true;
}

// The launcher must obtain this digest independently of the mutable game
// directory. Capture once so later environment changes cannot repin a session.
struct Pin {
    Digest expected{};
    bool configured=false, valid=false;
    Pin() noexcept {
        wchar_t text[65]{};
        SetLastError(ERROR_SUCCESS);
        const DWORD n=GetEnvironmentVariableW(L"EG_GAME_MANIFEST_SHA256",text,65);
        if (!n && GetLastError()==ERROR_ENVVAR_NOT_FOUND) return;
        configured=true;
        if (n!=64) return;
        char hex[64]{};
        for (size_t i=0;i<64;++i) {
            if (text[i]>127) return;
            hex[i]=static_cast<char>(text[i]);
        }
        valid=parseDigest(std::string_view(hex,64),expected);
    }
};
using Manifest=std::map<wstring,Digest,Less>;
bool parseManifest(const Root& root,const std::string& text,Manifest& items) {
    std::string_view remaining(text);
    if (remaining.substr(0,3)=="\xef\xbb\xbf") remaining.remove_prefix(3);
    while (!remaining.empty()) {
        auto e=remaining.find('\n');
        auto line=remaining.substr(0,e);
        remaining.remove_prefix(e==remaining.npos ? remaining.size() : e+1);
        if (!line.empty() && line.back()=='\r') line.remove_suffix(1);
        if (line.empty()) continue;
        if (line.size()<=66 || line.substr(64,2)!="  " || items.size()>=maxEntries) return false;
        Digest expected{};
        if (!parseDigest(line.substr(0,64),expected)) return false;
        wstring name(1024,0);
        const int n=MultiByteToWideChar(CP_UTF8,MB_ERR_INVALID_CHARS,line.data()+66,
            static_cast<int>(line.size()-66),name.data(),1024);
        if (!n) return false;
        name.resize(n);
        if (!validName(name,root) || !items.emplace(name,expected).second) return false;
    }
    return items.find(root.exe)!=items.end();
}

bool snapshot(std::vector<HMODULE>& list) {
    list.resize(maxModules);
    DWORD n{};
    constexpr DWORD length=maxModules*sizeof(HMODULE);
    if (!EnumProcessModulesEx(GetCurrentProcess(),list.data(),length,&n,LIST_MODULES_ALL) ||
        !n || n>length || n%sizeof(HMODULE)) return false;
    list.resize(n/sizeof(HMODULE));
    std::sort(list.begin(),list.end(),std::less<HMODULE>{});
    return true;
}

struct ReleaseModule {
    void operator()(HMODULE m) const noexcept { FreeLibrary(m); }
};
using Hold=std::unique_ptr<std::remove_pointer_t<HMODULE>,ReleaseModule>;
using Loaded=std::map<wstring,Hold,Less>;

// Keep a temporary loader reference while sampling each game image. Compare
// the physical image mapping name with the resolved name of the disk handle.
bool collect(const Root& root,const std::vector<HMODULE>& list,Loaded& loaded) {
    bool complete=true;
    const auto self=GetModuleHandleW(nullptr);
    wstring mapped(maxPath,0),logical(maxPath,0);
    for (auto m:list) {
        HMODULE pinned{};
        if (!m || !GetModuleHandleExW(GET_MODULE_HANDLE_EX_FLAG_FROM_ADDRESS,
                reinterpret_cast<LPCWSTR>(m),&pinned)) { complete=false; continue; }
        Hold hold(pinned);
        DWORD n=GetMappedFileNameW(GetCurrentProcess(),m,mapped.data(),maxPath);
        if (pinned!=m || !n || n>=maxPath) { complete=false; continue; }
        wstring_view path(mapped.data(),n);
        if (!same(path.substr(0,root.native.size()),root.native)) {
            // A game-relative path redirected outside the install tree must
            // not silently disappear from verification.
            n=GetModuleFileNameW(m,logical.data(),maxPath);
            if (!n || n>=maxPath ||
                same(wstring_view(logical.data(),n).substr(0,root.local.size()),root.local))
                complete=false;
            continue;
        }
        wstring name(path.substr(root.native.size()));
        if (!validName(name,root) || same(name,root.exe)!=(m==self) ||
            !loaded.emplace(name,std::move(hold)).second) complete=false;
    }
    return complete && loaded.find(root.exe)!=loaded.end();
}

// Only read ranges belonging to the pinned image in this process. A page
// disappearing, a guard page or an unreadable region yields incomplete.
struct CurrentImage {
    std::uintptr_t base{};
    DWORD size{};
    bool attach(HMODULE m) {
        MODULEINFO info{};
        if (!GetModuleInformation(GetCurrentProcess(),m,&info,sizeof(info)) ||
            info.lpBaseOfDll!=m || !info.SizeOfImage || info.SizeOfImage>(1u<<30)) return false;
        base=reinterpret_cast<std::uintptr_t>(m);
        size=info.SizeOfImage;
        return base<=UINTPTR_MAX-size;
    }
    bool read(DWORD rva,void* out,DWORD n) const {
        if (!n || rva>=size || n>size-rva) return false;
        const auto first=base+rva;
        for (auto pos=first;pos<first+n;) {
            MEMORY_BASIC_INFORMATION info{};
            if (VirtualQuery(reinterpret_cast<void*>(pos),&info,sizeof(info))!=sizeof(info) ||
                reinterpret_cast<std::uintptr_t>(info.AllocationBase)!=base ||
                info.Type!=MEM_IMAGE || info.State!=MEM_COMMIT ||
                (info.Protect&(PAGE_GUARD|PAGE_NOACCESS))) return false;
            const auto next=reinterpret_cast<std::uintptr_t>(info.BaseAddress)+info.RegionSize;
            if (next<=pos) return false;
            pos=next;
        }
        SIZE_T got{};
        return ReadProcessMemory(GetCurrentProcess(),reinterpret_cast<void*>(first),out,n,&got) && got==n;
    }
};

DWORD extent(const IMAGE_SECTION_HEADER& s) {
    return s.Misc.VirtualSize ? s.Misc.VirtualSize : s.SizeOfRawData;
}

struct ImageLayout {
    std::vector<IMAGE_SECTION_HEADER> sections;
    IMAGE_NT_HEADERS64 nt{};
    std::vector<DWORD> fixups;

    // Translate an RVA through the file's section table, never by treating
    // an RVA as a file offset. Directory ranges must be fully disk-backed.
    bool offsetOf(DWORD rva,DWORD bytes,U64& offset) const {
        for (const auto& s:sections) {
            if (rva<s.VirtualAddress) continue;
            const DWORD off=rva-s.VirtualAddress;
            const DWORD limit=std::min(extent(s),s.SizeOfRawData);
            if (off<=limit && bytes<=limit-off) {
                offset=static_cast<U64>(s.PointerToRawData)+off;
                return true;
            }
        }
        return false;
    }
    bool relocations(const File& f) {
        const auto& dir=nt.OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_BASERELOC];
        if (!dir.Size) return !dir.VirtualAddress;
        U64 offset{};
        if (dir.Size>(8u<<20) || !offsetOf(dir.VirtualAddress,dir.Size,offset)) return false;
        Bytes data(dir.Size);
        if (!f.read(offset,data.data(),dir.Size)) return false;
        for (size_t pos=0;pos<data.size();) {
            IMAGE_BASE_RELOCATION block{};
            if (data.size()-pos<sizeof(block)) return false;
            std::memcpy(&block,data.data()+pos,sizeof(block));
            if (block.SizeOfBlock<sizeof(block) || (block.SizeOfBlock%4)!=0 ||
                block.SizeOfBlock>data.size()-pos || (block.VirtualAddress&0xfffu)) return false;
            const size_t end=pos+block.SizeOfBlock;
            for (pos+=sizeof(block);pos<end;pos+=sizeof(WORD)) {
                WORD field{};
                std::memcpy(&field,data.data()+pos,sizeof(field));
                const int kind=field>>12;
                if (kind==IMAGE_REL_BASED_ABSOLUTE) continue;
                const DWORD at=block.VirtualAddress+(field&0xfffu);
                if (kind!=IMAGE_REL_BASED_DIR64 || static_cast<U64>(at)+8>nt.OptionalHeader.SizeOfImage ||
                    fixups.size()>=1'000'000) return false;
                fixups.push_back(at);
            }
        }
        std::sort(fixups.begin(),fixups.end());
        for (size_t i=1;i<fixups.size();++i)
            if (fixups[i]<fixups[i-1]+8) return false;
        return true;
    }

    bool parse(const File& f,const CurrentImage& image) {
        IMAGE_DOS_HEADER dos{},loadedDos{};
        if (!f.read(0,&dos,sizeof(dos)) || dos.e_magic!=IMAGE_DOS_SIGNATURE ||
            dos.e_lfanew<static_cast<LONG>(sizeof(dos)) || dos.e_lfanew>1<<20 ||
            !image.read(0,&loadedDos,sizeof(loadedDos)) || loadedDos.e_magic!=dos.e_magic ||
            loadedDos.e_lfanew!=dos.e_lfanew) return false;
        const auto at=static_cast<DWORD>(dos.e_lfanew);
        IMAGE_NT_HEADERS64 live{};
        if (!f.read(at,&nt,sizeof(nt)) || nt.Signature!=IMAGE_NT_SIGNATURE ||
            nt.FileHeader.Machine!=IMAGE_FILE_MACHINE_AMD64 ||
            nt.FileHeader.SizeOfOptionalHeader!=sizeof(IMAGE_OPTIONAL_HEADER64) ||
            !image.read(at,&live,sizeof(live)) || live.Signature!=nt.Signature ||
            std::memcmp(&live.FileHeader,&nt.FileHeader,sizeof(nt.FileHeader))) return false;
        const auto& opt=nt.OptionalHeader;
        const WORD count=nt.FileHeader.NumberOfSections;
        if (opt.Magic!=IMAGE_NT_OPTIONAL_HDR64_MAGIC || opt.SizeOfImage!=image.size ||
            live.OptionalHeader.SizeOfImage!=image.size || !count || count>96 ||
            opt.NumberOfRvaAndSizes!=IMAGE_NUMBEROF_DIRECTORY_ENTRIES ||
            opt.SizeOfHeaders>f.size || opt.SizeOfHeaders>image.size) return false;
        sections.resize(count);
        std::vector<IMAGE_SECTION_HEADER> liveTable(count);
        const DWORD table=at+sizeof(nt);
        const DWORD len=count*sizeof(IMAGE_SECTION_HEADER);
        if (table+len>opt.SizeOfHeaders || !f.read(table,sections.data(),len) ||
            !image.read(table,liveTable.data(),len) || std::memcmp(liveTable.data(),sections.data(),len))
            return false;
        DWORD end=opt.SizeOfHeaders;
        for (const auto& s:sections) {
            if (s.VirtualAddress<end || s.VirtualAddress>=image.size || extent(s)>image.size-s.VirtualAddress ||
                static_cast<U64>(s.PointerToRawData)+s.SizeOfRawData>f.size ||
                (s.SizeOfRawData && s.PointerToRawData<opt.SizeOfHeaders)) return false;
            end=s.VirtualAddress+extent(s);
        }
        // Dynamic relocations, hybrid and managed code require loader-specific
        // transforms. Do not report ordinary loader changes as tampering.
        if (opt.DataDirectory[IMAGE_DIRECTORY_ENTRY_COM_DESCRIPTOR].Size) return false;
        const auto& cfg=opt.DataDirectory[IMAGE_DIRECTORY_ENTRY_LOAD_CONFIG];
        if (cfg.Size) {
            IMAGE_LOAD_CONFIG_DIRECTORY64 info{};
            U64 off{};
            if (cfg.Size<sizeof(DWORD) || !offsetOf(cfg.VirtualAddress,cfg.Size,off) ||
                !f.read(off,&info,std::min<DWORD>(cfg.Size,sizeof(info))) ||
                info.DynamicValueRelocTable || info.DynamicValueRelocTableOffset ||
                info.DynamicValueRelocTableSection || info.CHPEMetadataPointer || info.HotPatchTableOffset)
                return false;
        }
        return relocations(f);
    }

    bool expectedCode(const File& f,const IMAGE_SECTION_HEADER& s,U64 mappedBase,Bytes& expected) const {
        const DWORD n=extent(s);
        const DWORD start=s.VirtualAddress;
        const DWORD end=start+n;
        if (!n || n>maxSection || (s.Characteristics&(IMAGE_SCN_MEM_WRITE|IMAGE_SCN_MEM_DISCARDABLE)))
            return false;
        for (auto index:{IMAGE_DIRECTORY_ENTRY_IAT,IMAGE_DIRECTORY_ENTRY_DELAY_IMPORT,IMAGE_DIRECTORY_ENTRY_IMPORT}) {
            const auto& dir=nt.OptionalHeader.DataDirectory[index];
            if (dir.Size && dir.VirtualAddress<end &&
                static_cast<U64>(dir.VirtualAddress)+dir.Size>start) return false;
        }
        expected.assign(n,0);
        if (!f.read(s.PointerToRawData,expected.data(),std::min(n,s.SizeOfRawData))) return false;
        auto it=std::lower_bound(fixups.begin(),fixups.end(),start);
        if (it!=fixups.begin() && *(it-1)+8>start) return false;
        // Relocate the private comparison buffer only. The actual game code
        // and file are never written. Include zero-fill up to VirtualSize.
        for (;it!=fixups.end() && *it<end;++it) {
            if (end-*it<8) return false;
            U64 value{};
            BYTE* p=expected.data()+(*it-start);
            std::memcpy(&value,p,sizeof(value));
            value+=mappedBase-nt.OptionalHeader.ImageBase;
            std::memcpy(p,&value,sizeof(value));
        }
        return true;
    }
};

template<class Reader>
Verdict checkCode(Provider& provider,Bytes& expected,DWORD rva,const Reader& image) {
    Sha disk(provider),live(provider);
    Bytes buf(chunk);
    if (!disk.add(expected.data(),static_cast<DWORD>(expected.size()))) return Verdict::incomplete;
    for (DWORD off=0;off<expected.size();off+=chunk) {
        auto n=static_cast<DWORD>(std::min<size_t>(chunk,expected.size()-off));
        if (!image.read(rva+off,buf.data(),n) || !live.add(buf.data(),n)) return Verdict::incomplete;
    }
    Digest a{},b{};
    if (!disk.finish(a) || !live.finish(b)) return Verdict::incomplete;
    return a==b ? Verdict::verified : Verdict::mismatch;
}

void checkModule(Provider& p,const File& file,HMODULE module,const wstring& name,Result& result,U64& budget) {
    CurrentImage image;
    ImageLayout pe;
    if (!image.attach(module) || !pe.parse(file,image)) {
        report(result,Verdict::incomplete,L"映像布局无法核验",name);
        return;
    }
    ++result.modules;
    unsigned before=result.sections;
    Bytes expected;
    for (const auto& s:pe.sections) {
        if (!(s.Characteristics&IMAGE_SCN_MEM_EXECUTE)) continue;
        if (extent(s)>budget) {
            report(result,Verdict::incomplete,L"代码节超出校验预算",name);
            continue;
        }
        budget-=extent(s);
        if (!pe.expectedCode(file,s,image.base,expected)) {
            report(result,Verdict::incomplete,L"不支持的可执行节",name);
            continue;
        }
        const auto verdict=checkCode(p,expected,s.VirtualAddress,image);
        if (verdict==Verdict::incomplete) report(result,verdict,L"代码节读取或摘要失败",name);
        else {
            ++result.sections;
            if (verdict==Verdict::mismatch) report(result,verdict,L"已加载代码节 SHA-256 不符",name);
        }
    }
    if (before==result.sections) report(result,Verdict::incomplete,L"没有可核验代码节",name);
}

Result verify(const Pin& pin,bool& matched) {
    Root root;
    Provider provider;
    Manifest manifest;
    if (!provider.alg || !root.init()) return {Verdict::incomplete,0,0,0,L"游戏路径或 SHA-256 不可用"};
    if (pin.configured && !pin.valid) return {Verdict::incomplete,0,0,0,L"清单固定值格式错误"};
    File manifestFile;
    if (!root.open(L"game-integrity.sha256",manifestFile) || !manifestFile.size ||
        manifestFile.size>(256u<<10)) return {Verdict::incomplete,0,0,0,L"清单缺失或长度无效"};
    std::string text(static_cast<size_t>(manifestFile.size),0);
    const DWORD length=static_cast<DWORD>(text.size());
    if (!manifestFile.read(0,text.data(),length)) return {Verdict::incomplete,0,0,0,L"清单读取失败"};
    if (pin.configured) {
        // Hash exactly the bytes subsequently parsed, including BOM and line endings.
        Digest actual{};
        Sha sha(provider);
        if (!sha.add(reinterpret_cast<BYTE*>(text.data()),length) || !sha.finish(actual))
            return {Verdict::incomplete,0,0,0,L"清单摘要失败"};
        if (actual!=pin.expected) return {Verdict::mismatch,0,0,0,L"清单 SHA-256 不符"};
        matched=true;
    }
    if (!parseManifest(root,text,manifest)) return {Verdict::incomplete,0,0,0,L"清单无效或未列出主程序"};
    Result result{Verdict::verified,0,0,0,{}};
    std::vector<HMODULE> first,last;
    Loaded loaded;
    if (!snapshot(first) || !collect(root,first,loaded))
        report(result,Verdict::incomplete,L"已加载映像枚举不完整");
    for (const auto& item:loaded)
        if (!manifest.count(item.first)) report(result,Verdict::incomplete,L"游戏目录已加载未登记模块",item.first);
    U64 budget=maxTotal,codeBudget=maxTotal;
    for (const auto& entry:manifest) {
        const auto& name=entry.first;
        File file;
        if (!root.open(name,file) || !file.size || file.size>maxFile || file.size>budget) {
            report(result,Verdict::incomplete,L"清单文件不可用或超出预算",name);
            continue;
        }
        budget-=file.size;
        Digest actual{};
        if (!file.digest(provider,actual)) {
            report(result,Verdict::incomplete,L"文件读取或摘要失败",name);
            continue;
        }
        ++result.files;
        if (actual!=entry.second) report(result,Verdict::mismatch,L"文件 SHA-256 不符",name);
        auto found=loaded.find(name);
        if (found!=loaded.end()) checkModule(provider,file,found->second.get(),name,result,codeBudget);
    }
    if (!snapshot(last) || first!=last) report(result,Verdict::incomplete,L"采样期间模块列表发生变化");
    if (result.verdict==Verdict::verified) result.detail=L"清单文件和已加载游戏代码节一致";
    return result;
}
} // namespace

Result VerifyGameIntegrity() noexcept {
    static const Pin pin;
    try {
        bool matched=false;
        auto result=verify(pin,matched);
        result.detail+=!pin.configured ? L"（清单未固定）" :
            matched ? L"（清单已固定并匹配）" : L"（清单固定值未通过校验）";
        return result;
    }
    catch (...) { return {Verdict::incomplete,0,0,0,{}}; }
}
} // namespace eg16
