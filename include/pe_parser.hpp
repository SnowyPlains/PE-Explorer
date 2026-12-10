#pragma once

#include <Windows.h>

PIMAGE_DOS_HEADER DosHeaderParser(BYTE* basePointer, LARGE_INTEGER fileSize);
PIMAGE_NT_HEADERS32 NtHeaderParser(BYTE* basePointer, PIMAGE_DOS_HEADER dosHeaderPtr);
void FileHeaderParser(PIMAGE_NT_HEADERS32 ntHeaderPtr);
void OptionalHeaderParser(PIMAGE_NT_HEADERS32 ntHeaderPtr);
void OptionalHeaderParser(PIMAGE_NT_HEADERS64 ntHeaderPtr);
PIMAGE_SECTION_HEADER SectionHeaderParser(PIMAGE_NT_HEADERS32 ntHeaderPtr);
PIMAGE_DATA_DIRECTORY GetDataDirectory(PIMAGE_NT_HEADERS32 ntHeaderPtr, int fileState, DWORD dataDirectoryIndex);
void EatParser(BYTE* fileBuffer, IMAGE_DATA_DIRECTORY exportDirectoryEntry, LARGE_INTEGER fileSize, DWORD sizeOfHeaders, PIMAGE_SECTION_HEADER sectionHeaderPtr, WORD numberOfSections);
void IatParser(BYTE* fileBuffer, IMAGE_DATA_DIRECTORY importDirectoryEntry, int fileState, LARGE_INTEGER fileSize, DWORD sizeOfHeaders, PIMAGE_SECTION_HEADER sectionHeaderPtr, WORD numberOfSections);