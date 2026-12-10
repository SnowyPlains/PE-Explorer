#include <iostream>
#include <cstdlib>

#include "utilities.hpp"
#include "pe_parser.hpp"

int wmain(int argc, wchar_t* argv[]) {
	if (!ValidateArguments(argc, 2)) {
		std::cout << "The program expects a single filepath to work!\n";

		return EXIT_FAILURE;
	}

	std::cout << "Preparing..\n";
	std::cout << "- Opening the file.. ";
	HANDLE fileHandle = CreateFileW(argv[1], GENERIC_READ, FILE_SHARE_READ, NULL, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, NULL);

	if (fileHandle == INVALID_HANDLE_VALUE) {
		std::cout << "Couldn't Open the File! Error Code: " << GetLastError() << "\n";

		return EXIT_FAILURE;
	}
	std::cout << "Done!\n";

	std::cout << "- Getting File Size.. ";
	LARGE_INTEGER fileSize;
	if (!GetFileSizeEx(fileHandle, &fileSize)) {
		std::cout << "Couldn't Get the File Size! Error Code: " << GetLastError() << "\n";

		CloseHandle(fileHandle);

		return EXIT_FAILURE;
	}
	std::cout << "Done!\n";

	std::cout << "- Creating a File Map.. ";
	HANDLE fileMapHandle = CreateFileMappingW(fileHandle, NULL, PAGE_READONLY, 0, 0, NULL);

	if (fileMapHandle == NULL) {
		std::cout << "Couldn't Create a File Map! Error Code: " << GetLastError() << "\n";

		CloseHandle(fileHandle);

		return EXIT_FAILURE;
	}
	std::cout << "Done!\n";

	std::cout << "- Creating a Map View.. ";
	LPVOID mapViewPtr = MapViewOfFile(fileMapHandle, FILE_MAP_READ, 0, 0, 0);

	if (mapViewPtr == NULL) {
		std::cout << "Failed to Create a Map View! Error Code: " << GetLastError() << "\n";

		CloseHandle(fileMapHandle);
		CloseHandle(fileHandle);

		return EXIT_FAILURE;
	}
	std::cout << "Done!\n";

	std::cout << "- Getting Base Pointer.. ";
	BYTE* basePointer = (BYTE*)mapViewPtr;
	std::cout << "Done!\n";

	std::cout << "Done!\n\n";
	std::cout << "---------------------------------------------\n\n";

	std::cout << "General Info:\n";
	std::cout << "- File Size: " << fileSize.QuadPart / 1000 << " KBs\n";
	std::cout << "- Base Pointer: " << &basePointer << "\n";
	std::cout << "\n---------------------------------------------\n\n";

	std::cout << "DOS Header:\n";
	PIMAGE_DOS_HEADER dosHeaderPtr = DosHeaderParser(basePointer, fileSize);

	if (dosHeaderPtr == nullptr) {
		UnmapViewOfFile(mapViewPtr);
		CloseHandle(fileMapHandle);
		CloseHandle(fileHandle);

		return EXIT_FAILURE;
	}
	std::cout << "\n---------------------------------------------\n\n";

	std::cout << "NT Header:\n";
	PIMAGE_NT_HEADERS32 ntHeaderPtr = NtHeaderParser(basePointer, dosHeaderPtr);

	if (ntHeaderPtr == nullptr) {
		UnmapViewOfFile(mapViewPtr);
		CloseHandle(fileMapHandle);
		CloseHandle(fileHandle);

		return EXIT_FAILURE;
	}
	std::cout << "\n---------------------------------------------\n\n";

	std::cout << "COFF (File Header):\n";
	FileHeaderParser(ntHeaderPtr);
	std::cout << "\n---------------------------------------------\n\n";

	int fileState = GetFileState(ntHeaderPtr);

	if (fileState == -1) {
		std::cout << "File State: Unknown!\n";

		UnmapViewOfFile(mapViewPtr);
		CloseHandle(fileMapHandle);
		CloseHandle(fileHandle);

		return EXIT_FAILURE;
	}

	std::cout << "Optional Header:\n";
	if (fileState == 0) {
		OptionalHeaderParser(ntHeaderPtr);
	}
	else if (fileState == 1)
	{
		PIMAGE_NT_HEADERS64 ntHeader64Ptr = (PIMAGE_NT_HEADERS64)ntHeaderPtr;
		OptionalHeaderParser(ntHeader64Ptr);
	}
	std::cout << "\n---------------------------------------------\n\n";

	std::cout << "Section Header:\n";
	PIMAGE_SECTION_HEADER sectionHeaderPtr = SectionHeaderParser(ntHeaderPtr);

	if (sectionHeaderPtr == nullptr) {
		UnmapViewOfFile(mapViewPtr);
		CloseHandle(fileMapHandle);
		CloseHandle(fileHandle);

		return EXIT_FAILURE;
	}
	std::cout << "\n---------------------------------------------\n\n";

	std::cout << "Data Directory:\n";
	std::cout << "1. Export Directory:\n";
	PIMAGE_DATA_DIRECTORY exportDirectory = GetDataDirectory(ntHeaderPtr, fileState, IMAGE_DIRECTORY_ENTRY_EXPORT);
	
	std::cout << "\n2. Import Directory\n";
	PIMAGE_DATA_DIRECTORY importDirectory = GetDataDirectory(ntHeaderPtr, fileState, IMAGE_DIRECTORY_ENTRY_IMPORT);
	std::cout << "\n---------------------------------------------\n\n";

	std::cout << "EAT:\n";
	if (exportDirectory != nullptr) {
		if (fileState == 0) {
			EatParser((BYTE*)mapViewPtr, *exportDirectory, fileSize, ntHeaderPtr->OptionalHeader.SizeOfHeaders, sectionHeaderPtr, ntHeaderPtr->FileHeader.NumberOfSections);
		}
		else if (fileState == 1) {
			PIMAGE_NT_HEADERS64 ntHeader64Ptr = (PIMAGE_NT_HEADERS64)ntHeaderPtr;

			EatParser((BYTE*)mapViewPtr, *exportDirectory, fileSize, ntHeader64Ptr->OptionalHeader.SizeOfHeaders, sectionHeaderPtr, ntHeader64Ptr->FileHeader.NumberOfSections);
		}
	}
	else {
		std::cout << "Skipped due to Non-Existence/Malformation!\n";
	}
	std::cout << "\n---------------------------------------------\n\n";

	std::cout << "IAT:\n";
	if (importDirectory != nullptr) {
		if (fileState == 0) {
			IatParser((BYTE*)mapViewPtr, *importDirectory, fileState, fileSize, ntHeaderPtr->OptionalHeader.SizeOfHeaders, sectionHeaderPtr, ntHeaderPtr->FileHeader.NumberOfSections);
		}
		else if (fileState == 1) {
			PIMAGE_NT_HEADERS64 ntHeader64Ptr = (PIMAGE_NT_HEADERS64)ntHeaderPtr;
		
			IatParser((BYTE*)mapViewPtr, *importDirectory, fileState, fileSize, ntHeader64Ptr->OptionalHeader.SizeOfHeaders, sectionHeaderPtr, ntHeader64Ptr->FileHeader.NumberOfSections);
		}
	}
	else {
		std::cout << "Skipped due to Non-Existence/Malformation!\n";
	}
	std::cout << "\n---------------------------------------------\n\n";
	
	UnmapViewOfFile(mapViewPtr);
	CloseHandle(fileMapHandle);
	CloseHandle(fileHandle);

	return EXIT_SUCCESS;
}