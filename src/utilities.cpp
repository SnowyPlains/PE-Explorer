#include <Windows.h>
#include <cstdint>

#include "utilities.hpp"

bool ValidateArguments(int argc, int neededArgAmount) {
	if (argc != neededArgAmount) {
		return false;
	}

	return true;
}

int GetFileState(PIMAGE_NT_HEADERS32 ntHeaderPtr) {
	if (ntHeaderPtr->OptionalHeader.Magic == IMAGE_NT_OPTIONAL_HDR32_MAGIC) {
		return 0;
	}
	else if (ntHeaderPtr->OptionalHeader.Magic == IMAGE_NT_OPTIONAL_HDR64_MAGIC) {
		return 1;
	}
	else {
		return -1;
	}
}