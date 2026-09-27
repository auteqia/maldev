#include <windows.h>
#include <stdio.h>

#define okay(msg, ...) printf("[+] " msg "\n", ##__VA_ARGS__)
#define info(msg, ...) printf("[i] " msg "\n", ##__VA_ARGS__)
#define error(msg, ...) printf("[!] " msg "\n", ##__VA_ARGS__)

// I have to decalre this function to avoid any errors
void TLS_callbacks(PVOID, DWORD dwReason, PVOID pContext);

// TLS Directory 
#pragma const_seg(".CRT$XLB") // array of TLS callback function pointers, so we need to put it in a read-only section
EXTERN_C const PIMAGE_TLS_CALLBACK pTLS_callback = (PIMAGE_TLS_CALLBACK)TLS_callbacks; // TLS callback function pointer
// C naming convention for TLS callback function, so EXTERN_C is used to avoid name mangling by C++ compiler
#pragma const_seg() // reset to default section ? 
#pragma comment (linker, "/INCLUDE:_tls_used") // include the TLS directory in the final executable (StartAddressOfRawData, EndAddressOfRawData, AddressOfIndex, AddressOfCallBacks)
#pragma comment (linker, "/INCLUDE:pTLS_callback") // include the TLS callback function pointer in the final executable

void TLS_callbacks(PVOID hModule, DWORD dwReason, PVOID pContext) {
	if (dwReason == DLL_PROCESS_ATTACH) {
		MessageBoxA(NULL, "TLS Callback Triggered", "TLS Callback", MB_OK);
	}
}

int main() {
	printf("There's nothing to see here...");
	getchar();
	return 0;
}



