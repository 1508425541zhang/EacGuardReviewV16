// Compile the game's Device wrapper and status logic against synthetic snapshots.
// All SDK entry points used by Device are implemented locally. No SDK is linked.
#define NOMINMAX
#include "eac_guard_local_sdk.h"
#include <winsvc.h>
#include <cstdio>
#include <cstdlib>

namespace {
constexpr unsigned gamePid=3000, launcher=1000, other=4000;
constexpr unsigned protectedFlag=EAC_AUTH_FLAG_PROTECTED, autoFlag=EAC_AUTH_FLAG_AUTO_FOLLOW;
unsigned assertions, scenarios, opens, closes, serviceCalls;
#define CHECK(c) do { ++assertions; if (!(c)) { \
    std::fprintf(stderr,"FAIL case %u line %d: %s\n",scenarios,__LINE__,#c); std::exit(1); } } while (false)

struct Fixture {
    EAC_STATUS_OUTPUT state{};
    DWORD last{},queryError{};
    bool isOpen{},denyProtect{};
    unsigned claims{},clears{},reads{};
} fake;

void reset(unsigned target=0, unsigned flags=0) {
    CHECK(!fake.isOpen && opens==closes);
    ++scenarios;
    fake={};
    auto& s=fake.state;
    s.Size=sizeof(s); s.Magic=EAC_RESPONSE_MAGIC; s.Version=EAC_GUARD_VERSION;
    s.DriverState=2; s.ProtectedPid=target; s.AuthFlags=flags;
    s.Capabilities=EAC_CAP_TARGET_PID|EAC_CAP_SECUREBOOT;
}
void untouched() {
    CHECK(!fake.claims && !fake.clears);
    CHECK(!fake.isOpen && opens==closes);
}
DWORD fakeLast() { return fake.last; }
DWORD fakePid() { return gamePid; }
SC_HANDLE fakeManager(LPCWSTR,LPCWSTR,DWORD) { ++serviceCalls;return nullptr; }
SC_HANDLE fakeOpen(SC_HANDLE,LPCWSTR,DWORD) { ++serviceCalls;return nullptr; }
BOOL fakeQuery(SC_HANDLE,SERVICE_STATUS*) { ++serviceCalls;return FALSE; }
BOOL fakeClose(SC_HANDLE) { ++serviceCalls;return FALSE; }
}

extern "C" BOOL EgLocalOpen(EG_LOCAL_CTX* ctx,const wchar_t* path) {
    CHECK(ctx && !ctx->Device && !path && !fake.isOpen);
    if (fake.state.ClientPid && fake.state.ClientPid!=gamePid) {
        fake.last=ERROR_ACCESS_DENIED;
        return FALSE;
    }
    ++opens;
    fake.state.ClientPid=gamePid;
    ++fake.state.OpenCount;
    fake.isOpen=true;
    ctx->Device=&fake;
    return TRUE;
}
extern "C" VOID EgLocalClose(EG_LOCAL_CTX* ctx) {
    CHECK(fake.isOpen && ctx->Device==&fake);
    ++closes;
    fake.isOpen=false;
    ctx->Device=nullptr;
    if (fake.state.OpenCount && --fake.state.OpenCount==0) fake.state.ClientPid=0;
}
extern "C" BOOL EgLocalStatus(EG_LOCAL_CTX* ctx,EAC_STATUS_OUTPUT* out) {
    CHECK(fake.isOpen && ctx->Device==&fake && out);
    ++fake.reads;
    if (fake.queryError) {
        fake.last=fake.queryError;
        return FALSE;
    }
    *out=fake.state;
    return TRUE;
}
extern "C" BOOL EgLocalProtect(EG_LOCAL_CTX* ctx,unsigned pid,unsigned flags) {
    CHECK(fake.isOpen && ctx->Device==&fake && !flags);
    CHECK(fake.state.ClientPid==gamePid && fake.state.OpenCount==1);
    CHECK(!(fake.state.AuthFlags&EAC_AUTH_FLAG_REVOKED));
    if (pid) {
        CHECK(pid==gamePid && !fake.state.ProtectedPid && !fake.state.AuthFlags);
        ++fake.claims;
        if (fake.denyProtect) return FALSE;
        fake.state.AuthFlags=protectedFlag;
    } else {
        CHECK(fake.state.ProtectedPid==gamePid && fake.state.AuthFlags==protectedFlag);
        ++fake.clears;
        fake.state.AuthFlags=0;
    }
    fake.state.ProtectedPid=pid;
    return TRUE;
}

// Intercept every service diagnostic in driver_status.hpp. Unexpected calls fail the test.
#define OpenSCManagerW fakeManager
#define OpenServiceW fakeOpen
#define QueryServiceStatus fakeQuery
#define CloseServiceHandle fakeClose
#define GetLastError fakeLast
#define GetCurrentProcessId fakePid
#include "driver_status.hpp"
using DriverStatus=eg14::driver::Status;
#include "device.inl"
#undef GetCurrentProcessId
#undef GetLastError
#undef CloseServiceHandle
#undef QueryServiceStatus
#undef OpenServiceW
#undef OpenSCManagerW

static void rejected(DriverStatus expected) {
    Device d;
    CHECK(d.acquire()==expected);
    CHECK(!d.borrowed && !d.owned && !d.current());
    d.close();
    untouched();
}

int main() {
    using Status=DriverStatus;
    reset(gamePid,protectedFlag);
    fake.state.ClientPid=launcher;
    fake.state.OpenCount=1;
    rejected(Status::deviceDenied);
    CHECK(!fake.reads && fake.state.ProtectedPid==gamePid);
    // The launcher releases the sole controller but leaves the actual binding.
    fake.state.ClientPid=0;
    fake.state.OpenCount=0;
    {
        Device d;
        CHECK(d.acquire()==Status::ready && d.borrowed && !d.owned && d.current());
        CHECK(fake.state.ClientPid==gamePid && fake.state.OpenCount==1);
        d.close();
        CHECK(!d.borrowed && !d.owned && !d.opened && !d.current());
        d.close();
        CHECK(fake.state.ProtectedPid==gamePid && fake.state.AuthFlags==protectedFlag);
        CHECK(!fake.state.ClientPid && !fake.state.OpenCount);
    }
    untouched();
    reset(gamePid,protectedFlag|autoFlag);
    {
        Device d;
        CHECK(d.acquire()==Status::ready && d.borrowed && !d.owned && d.current());
    }
    untouched();
    CHECK(fake.state.ProtectedPid==gamePid && fake.state.AuthFlags==(protectedFlag|autoFlag));
    std::puts("PASS launcher still open denied, fresh game open after launcher close, direct and auto-follow binding preserved");

    reset();
    {
        Device d;
        CHECK(d.acquire()==Status::ready && !d.borrowed && d.owned && d.current());
        CHECK(fake.claims==1 && !fake.clears && fake.state.ProtectedPid==gamePid);
        d.close(); d.close();
        CHECK(!d.current() && !d.owned && !d.borrowed);
    }
    CHECK(fake.clears==1 && !fake.state.ProtectedPid);
    reset();
    {
        Device d;
        CHECK(d.acquire()==Status::ready);
    }
    CHECK(fake.claims==1 && fake.clears==1);
    reset();fake.denyProtect=true;
    {
        Device d;
        CHECK(d.acquire()==Status::protectionDenied && !d.owned && !d.borrowed);
    }
    CHECK(fake.claims==1 && !fake.clears);
    std::puts("PASS owned binding acquired and cleared exactly once, destructor cleanup, rejected claim never cleared");

    reset(other,protectedFlag);rejected(Status::busy);
    reset(gamePid,protectedFlag);fake.state.Capabilities&=~EAC_CAP_TARGET_PID;rejected(Status::busy);
    reset(gamePid,protectedFlag);++fake.state.OpenCount;rejected(Status::busy);
    reset(gamePid,protectedFlag);fake.state.DriverState=0;rejected(Status::inactive);
    reset(gamePid,protectedFlag);fake.state.Version=0;rejected(Status::incompatible);
    reset(gamePid,protectedFlag);fake.queryError=ERROR_INVALID_DATA;rejected(Status::incompatible);
    reset(gamePid,protectedFlag|EAC_AUTH_FLAG_REVOKED);rejected(Status::revoked);
    reset(gamePid);rejected(Status::busy);
    reset(0,protectedFlag);rejected(Status::busy);
    reset(0,autoFlag);rejected(Status::busy);
    reset(gamePid,protectedFlag);fake.state.Capabilities&=~EAC_CAP_SECUREBOOT;
    {
        Device d;
        auto s=d.acquire();
        CHECK(s==Status::secureBootUnknown && !d.borrowed && !d.owned);
    }
    untouched();
    std::puts("PASS other PID, old driver, multiple opens, inactive, bad ABI, failed query, revocation, inconsistent state, missing secure boot rejected");

    reset(gamePid,protectedFlag);
    {
        Device d;CHECK(d.acquire()==Status::ready && d.borrowed);
        fake.state.ProtectedPid=other;
        CHECK(!d.current() && d.status==Status::protectionLost);
    }
    untouched();
    reset(gamePid,protectedFlag);
    {
        Device d;CHECK(d.acquire()==Status::ready && d.borrowed);
        fake.state.AuthFlags=EAC_AUTH_FLAG_REVOKED;
        CHECK(!d.current() && d.status==Status::revoked);
    }
    untouched();
    reset(gamePid,protectedFlag);
    {
        Device d;CHECK(d.acquire()==Status::ready && d.borrowed);
        fake.state.ClientPid=other;
        CHECK(!d.current() && d.status==Status::busy);
    }
    untouched();
    reset();
    {
        Device d;CHECK(d.acquire()==Status::ready && d.owned);
        fake.state.ProtectedPid=other;
        CHECK(!d.current() && d.status==Status::protectionLost);
    }
    CHECK(fake.claims==1 && !fake.clears && fake.state.ProtectedPid==other);
    reset();
    {
        Device d;CHECK(d.acquire()==Status::ready && d.owned);
        fake.state.AuthFlags=EAC_AUTH_FLAG_REVOKED;
        d.close();CHECK(d.status==Status::revoked);
    }
    CHECK(fake.claims==1 && !fake.clears);
    reset();
    {
        Device d;CHECK(d.acquire()==Status::ready && d.owned);
        fake.queryError=ERROR_DEVICE_NOT_CONNECTED;
        CHECK(!d.current() && d.status==Status::noDevice);
    }
    CHECK(fake.claims==1 && !fake.clears);
    CHECK(!fake.isOpen && opens==closes);
    std::puts("PASS recheck detects target and controller loss, revoked or unavailable status prevents cleanup of unverified targets");
    CHECK(!serviceCalls);
    std::printf("PASS %u fixture setups, %u assertions, simulated opens=%u closes=%u\n", scenarios,assertions,opens,closes);
}
