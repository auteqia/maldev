#include <stdio.h>
#include <windows.h>
#include <winternl.h>

// Function prototype for NtAllocateVirtualMemory
typedef NTSTATUS(WINAPI* PNtAllocateVirtualMemory)(
    HANDLE ProcessHandle,
    PVOID* BaseAddress,
    ULONG_PTR ZeroBits,
    PSIZE_T RegionSize,
    ULONG AllocationType,
    ULONG Protect);

// Function prototype for NtWriteVirtualMemory
typedef NTSTATUS(WINAPI* PNtWriteVirtualMemory)(
    HANDLE ProcessHandle,
    PVOID BaseAddress,
    PVOID Buffer,
    SIZE_T NumberOfBytesToWrite,
    PSIZE_T NumberOfBytesWritten);

// Function prototype for NtFreeVirtualMemory
typedef NTSTATUS(WINAPI* PNtFreeVirtualMemory)(
    HANDLE ProcessHandle,
    PVOID* BaseAddress,
    PSIZE_T RegionSize,
    ULONG FreeType);

// Function to get the address of a function in `ntdll.dll`
FARPROC GetFunctionAddress(const char* functionName) {
    HMODULE ntdll = GetModuleHandle("ntdll.dll");
    if (!ntdll) {
        printf("[!] Failed to get handle to ntdll.dll\n");
        return NULL;
    }

    FARPROC func = GetProcAddress(ntdll, functionName);
    if (!func) {
        printf("[!] Failed to get address of %s\n", functionName);
        return NULL;
    }

    return func;
}

// Function to load `ntdll.dll` into memory
BOOL LoadNtdllDirectly() {
    HANDLE process = GetCurrentProcess();
    PVOID baseAddress = NULL;
    SIZE_T regionSize = 0x1000; // Allocate a page for `ntdll.dll`

    PNtAllocateVirtualMemory NtAllocateVirtualMemory = (PNtAllocateVirtualMemory)GetFunctionAddress("NtAllocateVirtualMemory");
    if (!NtAllocateVirtualMemory) {
        return FALSE;
    }

    NTSTATUS status = NtAllocateVirtualMemory(process, &baseAddress, 0, &regionSize, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    if (status != STATUS_SUCCESS) {
        printf("[!] Failed to allocate memory for ntdll.dll\n");
        return FALSE;
    }

    HANDLE fileHandle = CreateFile("C:\\Windows\\System32\\ntdll.dll", GENERIC_READ, FILE_SHARE_READ, NULL, OPEN_EXISTING, 0, NULL);
    if (fileHandle == INVALID_HANDLE_VALUE) {
        printf("[!] Failed to open ntdll.dll\n");
        return FALSE;
    }

    DWORD fileSize = GetFileSize(fileHandle, NULL);
    DWORD bytesRead;
    ReadFile(fileHandle, baseAddress, fileSize, &bytesRead, NULL);
    CloseHandle(fileHandle);

    if (bytesRead != fileSize) {
        printf("[!] Failed to read ntdll.dll\n");
        return FALSE;
    }

    status = NtAllocateVirtualMemory(process, &baseAddress, 0, &regionSize, MEM_COMMIT | MEM_RESERVE, PAGE_EXECUTE_READWRITE);
    if (status != STATUS_SUCCESS) {
        printf("[!] Failed to change memory protection for ntdll.dll\n");
        return FALSE;
    }

    return TRUE;
}

// Function to replace `VirtualProtect` with the correct system call
BOOL ReplaceVirtualProtect() {
    LoadNtdllDirectly();

    // Get addresses of necessary functions
    PVOID NtAllocateVirtualMemory = GetFunctionAddress("NtAllocateVirtualMemory");
    PVOID NtWriteVirtualMemory = GetFunctionAddress("NtWriteVirtualMemory");
    PVOID NtFreeVirtualMemory = GetFunctionAddress("NtFreeVirtualMemory");

    if (!NtAllocateVirtualMemory || !NtWriteVirtualMemory || !NtFreeVirtualMemory) {
        return FALSE;
    }

    // Define the correct system call for `VirtualProtect`
    BYTE syscall[0x100];
    ZeroMemory(syscall, sizeof(syscall));

    // Example: Replace `VirtualProtect` with a direct system call
    // This is just an example and needs to be customized based on actual requirements

    // Write the correct system call into memory
    PNtWriteVirtualMemory NtWrite = (PNtWriteVirtualMemory)NtWriteVirtualMemory;
    SIZE_T bytesWritten;

    NTSTATUS status = NtWrite(GetCurrentProcess(), syscall, NtAllocateVirtualMemory, sizeof(syscall), &bytesWritten);
    if (status != STATUS_SUCCESS || bytesWritten != sizeof(syscall)) {
        printf("[!] Failed to write system call into memory\n");
        return FALSE;
    }

    // Free the allocated memory
    PNtFreeVirtualMemory NtFree = (PNtFreeVirtualMemory)NtFreeVirtualMemory;
    SIZE_T dummy;
    status = NtFree(GetCurrentProcess(), &syscall, NULL, MEM_RELEASE);
    if (status != STATUS_SUCCESS) {
        printf("[!] Failed to free allocated memory\n");
        return FALSE;
    }

    return TRUE;
}

int main() {
    // Step 1: Load ntdll.dll directly
    getchar(); // Pause for user input
    if (!LoadNtdllDirectly()) {
        printf("[!] Failed to load ntdll.dll directly\n");
        return 1;
    }
    printf("[+] Successfully loaded ntdll.dll directly\n");

    // Step 2: Replace VirtualProtect with the correct system call
    getchar(); // Pause for user input
    if (!ReplaceVirtualProtect()) {
        printf("[!] Failed to replace VirtualProtect\n");
        return 1;
    }
    printf("[+] Successfully replaced VirtualProtect\n");

    // Continue with your code or perform further actions
    getchar();
    return 0;
}
