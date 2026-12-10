#include <iostream>
#include <Windows.h>
#include <cstdint>
#include <format>
#include <chrono>
#include <string>
#include <array>
#include <string_view>
#include <utility>
#include <type_traits>

#include "pe_parser.hpp"

namespace {
	std::string FormatTime(DWORD originalTime) {
		std::chrono::sys_seconds sysTime{ std::chrono::seconds{ originalTime } };

		return std::format("{:%a %b %d %H:%M:%S %Y} UTC", sysTime);
	}

	void PrintFileCharacteristics(DWORD characteristics) {
		constexpr std::array<std::pair<WORD, std::string_view>, 16> flagTable = { {
		{ IMAGE_FILE_RELOCS_STRIPPED,         "IMAGE_FILE_RELOCS_STRIPPED" },
		{ IMAGE_FILE_EXECUTABLE_IMAGE,        "IMAGE_FILE_EXECUTABLE_IMAGE" },
		{ IMAGE_FILE_LINE_NUMS_STRIPPED,      "IMAGE_FILE_LINE_NUMS_STRIPPED" },
		{ IMAGE_FILE_LOCAL_SYMS_STRIPPED,     "IMAGE_FILE_LOCAL_SYMS_STRIPPED" },
		{ IMAGE_FILE_AGGRESIVE_WS_TRIM,       "IMAGE_FILE_AGGRESIVE_WS_TRIM" },
		{ IMAGE_FILE_LARGE_ADDRESS_AWARE,     "IMAGE_FILE_LARGE_ADDRESS_AWARE" },
		{ 0x0040,                             "IMAGE_FILE_RESERVED (0x0040)" },
		{ IMAGE_FILE_BYTES_REVERSED_LO,       "IMAGE_FILE_BYTES_REVERSED_LO" },
		{ IMAGE_FILE_32BIT_MACHINE,           "IMAGE_FILE_32BIT_MACHINE" },
		{ IMAGE_FILE_DEBUG_STRIPPED,          "IMAGE_FILE_DEBUG_STRIPPED" },
		{ IMAGE_FILE_REMOVABLE_RUN_FROM_SWAP, "IMAGE_FILE_REMOVABLE_RUN_FROM_SWAP" },
		{ IMAGE_FILE_NET_RUN_FROM_SWAP,       "IMAGE_FILE_NET_RUN_FROM_SWAP" },
		{ IMAGE_FILE_SYSTEM,                  "IMAGE_FILE_SYSTEM" },
		{ IMAGE_FILE_DLL,                     "IMAGE_FILE_DLL" },
		{ IMAGE_FILE_UP_SYSTEM_ONLY,          "IMAGE_FILE_UP_SYSTEM_ONLY" },
		{ IMAGE_FILE_BYTES_REVERSED_HI,       "IMAGE_FILE_BYTES_REVERSED_HI" }
		} };

		std::cout << std::format("- Characteristics: 0x{:04X}\n", characteristics);

		for (const std::pair<WORD, std::string_view>& entry : flagTable) {
			if ((characteristics & entry.first) != 0) {
				std::cout << std::format("	[0x{:04X}] {}\n", entry.first, entry.second);
			}
		}
	}

	void PrintSubsystem(WORD subsystem) {
		std::cout << "- Subsystem: ";
		
		if (subsystem == IMAGE_SUBSYSTEM_UNKNOWN) {
			std::cout << "Unknown\n";
		}
		else if (subsystem == IMAGE_SUBSYSTEM_NATIVE) {
			std::cout << "Device Driver / Native System Processes\n";
		}
		else if (subsystem == IMAGE_SUBSYSTEM_WINDOWS_GUI) {
			std::cout << "Windows GUI\n";
		}
		else if (subsystem == IMAGE_SUBSYSTEM_WINDOWS_CUI) {
			std::cout << "Windows CUI\n";
		}
		else if (subsystem == IMAGE_SUBSYSTEM_OS2_CUI) {
			std::cout << "OS/2 CUI\n";
		}
		else if (subsystem == IMAGE_SUBSYSTEM_POSIX_CUI) {
			std::cout << "POSIX CUI\n";
		}
		else if (subsystem == IMAGE_SUBSYSTEM_WINDOWS_CE_GUI) {
			std::cout << "Windows CE\n";
		}
		else if (subsystem == IMAGE_SUBSYSTEM_EFI_APPLICATION) {
			std::cout << "EFI Application\n";
		}
		else if (subsystem == IMAGE_SUBSYSTEM_EFI_BOOT_SERVICE_DRIVER) {
			std::cout << "EFI Driver With Boot Services\n";
		}
		else if (subsystem == IMAGE_SUBSYSTEM_EFI_RUNTIME_DRIVER) {
			std::cout << "EFI Driver With Run-Time Services\n";
		}
		else if (subsystem == IMAGE_SUBSYSTEM_EFI_ROM) {
			std::cout << "EFI ROM Image\n";
		}
		else if (subsystem == IMAGE_SUBSYSTEM_XBOX) {
			std::cout << "Xbox System\n";
		}
		else if (subsystem == IMAGE_SUBSYSTEM_WINDOWS_BOOT_APPLICATION) {
			std::cout << "Boot Application\n";
		}
	}

	std::string GetSectionPermissions(DWORD characteristics) {
		std::string permissions = "---";
		
		if (characteristics & IMAGE_SCN_MEM_READ) {
			permissions[0] = 'R';
		}

		if (characteristics & IMAGE_SCN_MEM_WRITE) {
			permissions[1] = 'W';
		}

		if (characteristics & IMAGE_SCN_MEM_EXECUTE) {
			permissions[2] = 'X';
		}

		return permissions;
	}

	bool RvaToFileOffset(DWORD rva, LARGE_INTEGER fileSize, DWORD sizeOfHeaders, PIMAGE_SECTION_HEADER sectionHeaderPtr, WORD numberOfSections, DWORD* fileOffset) {
		if (rva < sizeOfHeaders) {
			if (static_cast<LONGLONG>(rva) >= fileSize.QuadPart) {
				return false;
			}

			*fileOffset = rva;
			return true;
		}

		for (WORD i = 0; i < numberOfSections; i++) {
			DWORD secVirtAddr = sectionHeaderPtr[i].VirtualAddress;
			DWORD secRawPtr = sectionHeaderPtr[i].PointerToRawData;
			DWORD secRawSize = sectionHeaderPtr[i].SizeOfRawData;

			uint64_t secVirtEnd = static_cast<uint64_t>(secVirtAddr) + secRawSize;
			uint64_t secRawEnd = static_cast<uint64_t>(secRawPtr) + secRawSize;

			if (rva >= secVirtAddr && rva < secVirtEnd) {
				if (secRawEnd <= static_cast<uint64_t>(fileSize.QuadPart)) {
					DWORD offset = (rva - secVirtAddr) + secRawPtr;

					if (static_cast<LONGLONG>(offset) >= fileSize.QuadPart) {
						return false;
					}

					if (offset >= secRawEnd) {
						return false;
					}

					*fileOffset = offset;
					return true;
				}
			}
		}

		return false;
	}

	template <typename ThunkT>
	void ParseImportThunks(BYTE* fileBuffer, DWORD lookupTableOffset, DWORD iatBaseOffset, LARGE_INTEGER fileSize, DWORD sizeOfHeaders, PIMAGE_SECTION_HEADER sectionHeaderPtr, WORD numberOfSections)
	{
		static_assert(
			std::is_same_v<ThunkT, IMAGE_THUNK_DATA32> ||
			std::is_same_v<ThunkT, IMAGE_THUNK_DATA64>,
			"ThunkT must be IMAGE_THUNK_DATA32 or IMAGE_THUNK_DATA64"
			);

		const ThunkT* lookupTable = reinterpret_cast<const ThunkT*>(fileBuffer + lookupTableOffset);

		std::cout << std::format("{:<45} {:<18} {}\n", "Function / Ordinal", "Hint", "IAT File Offset");
		std::cout << std::string(80, '-') << "\n";

		for (DWORD i = 0; lookupTable[i].u1.AddressOfData != 0; i++) {
			DWORD iatItemOffset = iatBaseOffset + (i * sizeof(ThunkT));

			bool isOrdinal = false;
			WORD ordinalValue = 0;

			if constexpr (std::is_same_v<ThunkT, IMAGE_THUNK_DATA32>) {
				if (IMAGE_SNAP_BY_ORDINAL32(lookupTable[i].u1.Ordinal)) {
					isOrdinal = true;
					ordinalValue = IMAGE_ORDINAL32(lookupTable[i].u1.Ordinal);
				}
			}
			else {
				if (IMAGE_SNAP_BY_ORDINAL64(lookupTable[i].u1.Ordinal)) {
					isOrdinal = true;
					ordinalValue = IMAGE_ORDINAL64(lookupTable[i].u1.Ordinal);
				}
			}

			if (isOrdinal) {
				std::cout << std::format("{:<45} {:<18} 0x{:08X}\n", std::format("Ordinal: {}", ordinalValue), "N/A", iatItemOffset);
			}
			else {
				DWORD importByNameRva = static_cast<DWORD>(lookupTable[i].u1.AddressOfData);
				DWORD importByNameOffset{};

				if (!RvaToFileOffset(importByNameRva, fileSize, sizeOfHeaders, sectionHeaderPtr, numberOfSections, &importByNameOffset)) {
					std::cout << std::format("{:<45} {:<18} 0x{:08X}\n", "[Invalid RVA]", "N/A", iatItemOffset);

					continue;
				}

				PIMAGE_IMPORT_BY_NAME importByName = reinterpret_cast<PIMAGE_IMPORT_BY_NAME>(fileBuffer + importByNameOffset);
				const char* funcName = reinterpret_cast<const char*>(importByName->Name);

				std::cout << std::format("{:<45} 0x{:04X}             0x{:08X}\n", funcName, importByName->Hint, iatItemOffset);
			}
		}
	}
}

PIMAGE_DOS_HEADER DosHeaderParser(BYTE* basePointer, LARGE_INTEGER fileSize) {
	PIMAGE_DOS_HEADER dosHeaderPtr = (PIMAGE_DOS_HEADER)basePointer;

	std::cout << "- Magic: ";
	if (dosHeaderPtr->e_magic != IMAGE_DOS_SIGNATURE) {
		std::cout << std::format("0x{:X}", dosHeaderPtr->e_magic) << " (Invalid)\n";

		return nullptr;
	}
	std::cout << std::format("0x{:X}", dosHeaderPtr->e_magic) << " (Valid)\n";

	std::cout << "- e_lfanew: ";
	if (dosHeaderPtr->e_lfanew < 64) {
		std::cout << std::format("0x{:X}", dosHeaderPtr->e_lfanew) << " (Invalid: < 64)\n";

		return nullptr;
	}
	else if ((dosHeaderPtr->e_lfanew % 4) != 0) {
		std::cout << std::format("0x{:X}", dosHeaderPtr->e_lfanew) << " (Invalid: % 4 != 0)\n";

		return nullptr;
	}
	else if ((dosHeaderPtr->e_lfanew + sizeof(IMAGE_NT_HEADERS32)) > UINT32_MAX) {
		std::cout << std::format("0x{:X}", dosHeaderPtr->e_lfanew) << " (Invalid: > UINT32_MAX)\n";

		return nullptr;
	}
	else if ((dosHeaderPtr->e_lfanew + sizeof(IMAGE_NT_HEADERS32)) > fileSize.QuadPart) {
		std::cout << std::format("0x{:X}", dosHeaderPtr->e_lfanew) << " (Invalid: > File Size)\n";

		return nullptr;
	}
	std::cout << std::format("0x{:X}", dosHeaderPtr->e_lfanew) << " (Valid)\n";

	return dosHeaderPtr;
}

PIMAGE_NT_HEADERS32 NtHeaderParser(BYTE* basePointer, PIMAGE_DOS_HEADER dosHeaderPtr) {
	PIMAGE_NT_HEADERS32 ntHeaderPtr = (PIMAGE_NT_HEADERS32)(basePointer + dosHeaderPtr->e_lfanew);

	std::cout << "- Signature: ";
	if (ntHeaderPtr->Signature != 0x4550) {
		std::cout << std::format("0x{:X}", ntHeaderPtr->Signature) << " (Invalid)\n";

		return nullptr;
	}
	std::cout << std::format("0x{:X}", ntHeaderPtr->Signature) << " (Valid)\n";

	return ntHeaderPtr;
}

void FileHeaderParser(PIMAGE_NT_HEADERS32 ntHeaderPtr) {
	std::cout << "- Machine: ";
	if (ntHeaderPtr->FileHeader.Machine == IMAGE_FILE_MACHINE_I386) {
		std::cout << "I386\n";
	}
	else if (ntHeaderPtr->FileHeader.Machine == IMAGE_FILE_MACHINE_AMD64) {
		std::cout << "AMD64\n";
	}
	else if (ntHeaderPtr->FileHeader.Machine == IMAGE_FILE_MACHINE_ARM64) {
		std::cout << "ARM64\n";
	}
	else {
		std::cout << "Unknown\n";
	}

	std::cout << "- Number of Sections: " << ntHeaderPtr->FileHeader.NumberOfSections << "\n";

	std::string formattedTime = FormatTime(ntHeaderPtr->FileHeader.TimeDateStamp);
	std::cout << "- Time Date Stamp: " << formattedTime << " (" << ntHeaderPtr->FileHeader.TimeDateStamp << ")\n";
	PrintFileCharacteristics(ntHeaderPtr->FileHeader.Characteristics);
}

void OptionalHeaderParser(PIMAGE_NT_HEADERS32 ntHeaderPtr) {
	std::cout << "- File State: PE32 (32-bit)\n";
	std::cout << std::format("- Address of Entry Point: 0x{:08X}\n", ntHeaderPtr->OptionalHeader.AddressOfEntryPoint);
	std::cout << std::format("- Image Base: 0x{:08X}\n", ntHeaderPtr->OptionalHeader.ImageBase);
	std::cout << "- Section Alignment: " << ntHeaderPtr->OptionalHeader.SectionAlignment << "\n";
	std::cout << "- File Alignment: " << ntHeaderPtr->OptionalHeader.FileAlignment << "\n";
	PrintSubsystem(ntHeaderPtr->OptionalHeader.Subsystem);
	std::cout << "- Size of Image: " << ntHeaderPtr->OptionalHeader.SizeOfImage << " bytes\n";
	std::cout << "- Size of Headers: " << ntHeaderPtr->OptionalHeader.SizeOfHeaders << " bytes\n";
}

void OptionalHeaderParser(PIMAGE_NT_HEADERS64 ntHeaderPtr) {
	std::cout << "- File State: PE32+ (64-bit)\n";
	std::cout << std::format("- Address of Entry Point: 0x{:08X}\n", ntHeaderPtr->OptionalHeader.AddressOfEntryPoint);
	std::cout << std::format("- Image Base: 0x{:08X}\n", ntHeaderPtr->OptionalHeader.ImageBase);
	std::cout << "- Section Alignment: " << ntHeaderPtr->OptionalHeader.SectionAlignment << "\n";
	std::cout << "- File Alignment: " << ntHeaderPtr->OptionalHeader.FileAlignment << "\n";
	PrintSubsystem(ntHeaderPtr->OptionalHeader.Subsystem);
	std::cout << "- Size of Image: " << ntHeaderPtr->OptionalHeader.SizeOfImage / 1000 << " KBs\n";
	std::cout << "- Size of Headers: " << ntHeaderPtr->OptionalHeader.SizeOfHeaders << " bytes\n";
}

PIMAGE_SECTION_HEADER SectionHeaderParser(PIMAGE_NT_HEADERS32 ntHeaderPtr) {
	PIMAGE_SECTION_HEADER sectionHeaderPtr = IMAGE_FIRST_SECTION(ntHeaderPtr);

	std::cout << std::format("{:<10}   {:<12}   {:<12}   {:<15}   {:<20}   {:<20}   {}\n",
		"Name", "V. Size", "V. Address", "Data Raw Size", "Data Raw Pointer", "Characteristics", "Permissions");

	std::cout << std::string(118, '-') << "\n";

	for (int i = 0; i < ntHeaderPtr->FileHeader.NumberOfSections; i++) {
		std::string permissions = GetSectionPermissions(sectionHeaderPtr[i].Characteristics);
		
		std::cout << std::format("{:<10}   {:<12}   {:<12}   {:<15}   {:<20}   {:<20}   {}\n",
			std::format("{:.8s}", reinterpret_cast<const char*>(sectionHeaderPtr[i].Name)),
			std::format("0x{:08X}", sectionHeaderPtr[i].Misc.VirtualSize),
			std::format("0x{:08X}", sectionHeaderPtr[i].VirtualAddress),
			std::format("0x{:08X}", sectionHeaderPtr[i].SizeOfRawData),
			std::format("0x{:08X}", sectionHeaderPtr[i].PointerToRawData),
			std::format("0x{:08X}", sectionHeaderPtr[i].Characteristics),
			permissions
		);
	}

	return sectionHeaderPtr;
}

PIMAGE_DATA_DIRECTORY GetDataDirectory(PIMAGE_NT_HEADERS32 ntHeaderPtr, int fileState, DWORD dataDirectoryIndex) {
	if (fileState == 0) {
		std::cout << "- Checking the Presence of the Directory.. ";
		if (ntHeaderPtr->OptionalHeader.NumberOfRvaAndSizes < dataDirectoryIndex) {
			std::cout << "Not Found!\n";

			return nullptr;
		}
		std::cout << "Done!\n";

		PIMAGE_DATA_DIRECTORY dataDirectory = (PIMAGE_DATA_DIRECTORY)&ntHeaderPtr->OptionalHeader.DataDirectory[dataDirectoryIndex];
	
		std::cout << "- Checking Data inside the Directory.. ";
		if (dataDirectory->VirtualAddress == 0 || dataDirectory->Size == 0) {
			std::cout << "Data Directory is Malformed!\n";

			return nullptr;
		}
		std::cout << "Done!\n";

		return dataDirectory;
	}
	else if (fileState == 1) {
		PIMAGE_NT_HEADERS64 ntHeaderPtr64 = (PIMAGE_NT_HEADERS64)ntHeaderPtr;

		std::cout << "- Checking the Presence of the Directory.. ";
		if (ntHeaderPtr64->OptionalHeader.NumberOfRvaAndSizes < dataDirectoryIndex) {
			std::cout << "Not Found!\n";

			return nullptr;
		}
		std::cout << "Done!\n";

		PIMAGE_DATA_DIRECTORY dataDirectory = (PIMAGE_DATA_DIRECTORY)&ntHeaderPtr64->OptionalHeader.DataDirectory[dataDirectoryIndex];
	
		std::cout << "- Checking Data inside the Directory.. ";
		if (dataDirectory->VirtualAddress == 0 || dataDirectory->Size == 0) {
			std::cout << "Data Directory is Malformed!\n";

			return nullptr;
		}
		std::cout << "Done!\n";

		return dataDirectory;
	}
	else {
		std::cout << "Unknown File State!\n";

		return nullptr;
	}
}

void EatParser(BYTE* fileBuffer, IMAGE_DATA_DIRECTORY exportDirectoryEntry, LARGE_INTEGER fileSize, DWORD sizeOfHeaders, PIMAGE_SECTION_HEADER sectionHeaderPtr, WORD numberOfSections) {
	DWORD exportDirectoryOffset{};
	if (!RvaToFileOffset(exportDirectoryEntry.VirtualAddress, fileSize, sizeOfHeaders, sectionHeaderPtr, numberOfSections, &exportDirectoryOffset)) {
		std::cout << "Failed to convert Virtual Address to File Offset!\n";

		return;
	}

	PIMAGE_EXPORT_DIRECTORY exportDirectory = reinterpret_cast<PIMAGE_EXPORT_DIRECTORY>(fileBuffer + exportDirectoryOffset);

	DWORD addrOfFuncOffset{};
	if (!RvaToFileOffset(exportDirectory->AddressOfFunctions, fileSize, sizeOfHeaders, sectionHeaderPtr, numberOfSections, &addrOfFuncOffset)) {
		std::cout << "Failed to convert Address of Functions to File Offset!\n";

		return;
	}

	DWORD addrOfNamesOffset{};
	if (!RvaToFileOffset(exportDirectory->AddressOfNames, fileSize, sizeOfHeaders, sectionHeaderPtr, numberOfSections, &addrOfNamesOffset)) {
		std::cout << "Failed to convert Address of Names to File Offset!\n";

		return;
	}

	DWORD addrOfNameOrdOffset{};
	if (!RvaToFileOffset(exportDirectory->AddressOfNameOrdinals, fileSize, sizeOfHeaders, sectionHeaderPtr, numberOfSections, &addrOfNameOrdOffset)) {
		std::cout << "Failed to convert Address of Name Ordinals to File Offset!\n";

		return;
	}

	DWORD* eat = reinterpret_cast<DWORD*>(fileBuffer + addrOfFuncOffset);
	DWORD* enpt = reinterpret_cast<DWORD*>(fileBuffer + addrOfNamesOffset);
	WORD* eot = reinterpret_cast<WORD*>(fileBuffer + addrOfNameOrdOffset);

	DWORD exportStartRva = exportDirectoryEntry.VirtualAddress;
	DWORD exportEndRva = exportStartRva + exportDirectoryEntry.Size;

	for (DWORD i = 0; i < exportDirectory->NumberOfFunctions; i++) {
		DWORD funcRva = eat[i];

		if (funcRva == 0) {
			continue;
		}

		DWORD publicOrdinal = exportDirectory->Base + i;
		const char* funcName = "[No Name]";

		for (DWORD j = 0; j < exportDirectory->NumberOfNames; j++) {
			if (eot[j] == i) {
				DWORD funcNameOffset{};
				if (!RvaToFileOffset(enpt[j], fileSize, sizeOfHeaders, sectionHeaderPtr, numberOfSections, &funcNameOffset)) {
					std::cout << "Failed to convert Function Name's RVA to File Offset!\n";

					break;
				}

				funcName = reinterpret_cast<const char*>(fileBuffer + funcNameOffset);

				break;
			}
		}

		if (funcRva >= exportStartRva && funcRva < exportEndRva) {
			DWORD forwarderOffset{};

			if (!RvaToFileOffset(funcRva, fileSize, sizeOfHeaders, sectionHeaderPtr, numberOfSections, &forwarderOffset)) {
				std::cout << "Failed to convert Forwarder's RVA to File Offset!\n";

				continue;
			}

			const char* forwarderName = reinterpret_cast<const char*>(fileBuffer + forwarderOffset);
			std::cout << std::format("- Function Name: {} | Ordinal: {} | Forwarded: {}\n", funcName, publicOrdinal, forwarderName);

			continue;
		}

		DWORD funcOffset{};
		if (!RvaToFileOffset(funcRva, fileSize, sizeOfHeaders, sectionHeaderPtr, numberOfSections, &funcOffset)) {
			std::cout << "Failed to convert the Function's RVA to File Offset!\n";

			return;
		}

		std::cout << std::format("- Function Name: {} | Ordinal: {} | RVA: 0x{:08X} | File Offset: 0x{:08X}\n", funcName, publicOrdinal, funcRva, funcOffset);
	}
}

void IatParser(BYTE* fileBuffer, IMAGE_DATA_DIRECTORY importDirectoryEntry, int fileState, LARGE_INTEGER fileSize, DWORD sizeOfHeaders, PIMAGE_SECTION_HEADER sectionHeaderPtr, WORD numberOfSections)
{
	DWORD importDirOffset{};
	if (!RvaToFileOffset(importDirectoryEntry.VirtualAddress, fileSize, sizeOfHeaders, sectionHeaderPtr, numberOfSections, &importDirOffset)) {
		std::cout << "Failed to convert Import Directory RVA to File Offset!\n";

		return;
	}

	PIMAGE_IMPORT_DESCRIPTOR importDesc = reinterpret_cast<PIMAGE_IMPORT_DESCRIPTOR>(fileBuffer + importDirOffset);

	DWORD maxDescriptors = importDirectoryEntry.Size / sizeof(IMAGE_IMPORT_DESCRIPTOR);

	for (DWORD d = 0; d < maxDescriptors; d++) {
		if (importDesc[d].OriginalFirstThunk == 0 &&
			importDesc[d].TimeDateStamp == 0 &&
			importDesc[d].ForwarderChain == 0 &&
			importDesc[d].Name == 0 &&
			importDesc[d].FirstThunk == 0)
		{
			break;
		}

		DWORD dllNameOffset{};
		if (!RvaToFileOffset(importDesc[d].Name, fileSize, sizeOfHeaders, sectionHeaderPtr, numberOfSections, &dllNameOffset)) {
			std::cout << "Failed to convert DLL Name RVA to File Offset!\n";

			continue;
		}

		const char* dllName = reinterpret_cast<const char*>(fileBuffer + dllNameOffset);

		DWORD iatOffset{};
		if (!RvaToFileOffset(importDesc[d].FirstThunk, fileSize, sizeOfHeaders, sectionHeaderPtr, numberOfSections, &iatOffset)) {
			std::cout << std::format("Failed to convert FirstThunk (IAT) RVA for {}\n", dllName);

			continue;
		}

		DWORD lookupOffset = iatOffset;
		if (importDesc[d].OriginalFirstThunk != 0) {
			if (!RvaToFileOffset(importDesc[d].OriginalFirstThunk, fileSize, sizeOfHeaders, sectionHeaderPtr, numberOfSections, &lookupOffset)) {
				std::cout << std::format("Failed to convert OriginalFirstThunk (ILT) RVA for {}\n", dllName);

				continue;
			}
		}

		std::cout << std::format("\nDLL: {}\n", dllName);

		if (fileState == 0) {
			ParseImportThunks<IMAGE_THUNK_DATA32>(fileBuffer, lookupOffset, iatOffset, fileSize, sizeOfHeaders, sectionHeaderPtr, numberOfSections);
		}
		else if (fileState == 1) {
			ParseImportThunks<IMAGE_THUNK_DATA64>(fileBuffer, lookupOffset, iatOffset, fileSize, sizeOfHeaders, sectionHeaderPtr, numberOfSections);
		}
	}
}