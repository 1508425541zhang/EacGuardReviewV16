// A genuine DIR64 fixup in an executable, read-only section. The pointer
// is never executed. The fixture checks that normal relocation is accepted.
#ifndef FIXTURE_NUMBER
#define FIXTURE_NUMBER 16
#endif
extern "C" __declspec(dllexport) int FixtureValue() { return FIXTURE_NUMBER; }
#pragma section(".xrel",execute,read)
extern "C" __declspec(dllexport) __declspec(allocate(".xrel"))
int (*const RelocatedFixture)() = &FixtureValue;
