# PE-Explorer
A command-line Windows PE inspection tool written in C++ using the Windows API.

PE-Explorer parses PE files directly from disk using memory-mapped file access, allowing users to inspect executable headers, sections, imports, exports, and other structural information.

The project was developed to deepen my understanding of the Windows Portable Executable format, Windows internals, binary parsing, and multi-file C++ software development.

## Features
1) **General file information**
- File size
- Memory-mapped file base address

2) **DOS Header**
- DOS header inspection
- PE header location

3) **NT Headers**
- NT signature inspection
- PE32 and PE32+ identification

4) **COFF File Header**
- File header information
- Number of sections
- Machine type and file characteristics

5) **Optional Header**
- PE32 and PE32+ support
- Image information
- Data directory information

6) **Section Headers**
- Section information
- Section characteristics
- Virtual and raw file layout

7) **Import Directory**
- Imported libraries
- Import address table (IAT) inspection

8) **Export Directory**
- Exported functions
- Export address table (EAT) inspection

## Technologies
- C++20
- WinAPI
- Windows PE Format
- CMake

## Usage
Provide a single path to a PE file as a command-line argument.

**Example:**
```
.\PE-Explorer.exe "C:\Path\To\example.exe"
```

## Sample Output
The output is from running PE-Explorer on itself
```
Preparing..
- Opening the file.. Done!
- Getting File Size.. Done!
- Creating a File Map.. Done!
- Creating a Map View.. Done!
- Getting Base Pointer.. Done!
Done!

---------------------------------------------

General Info:
- File Size: 269 KBs
- Base Pointer: 0000000E0B76FB38

---------------------------------------------

DOS Header:
- Magic: 0x5A4D (Valid)
- e_lfanew: 0xF0 (Valid)

---------------------------------------------

NT Header:
- Signature: 0x4550 (Valid)

---------------------------------------------

COFF (File Header):
- Machine: AMD64
- Number of Sections: 6
- Time Date Stamp: Thu Dec 10 21:50:31 2026 UTC (1796939431)
- Characteristics: 0x0022
        [0x0002] IMAGE_FILE_EXECUTABLE_IMAGE
        [0x0020] IMAGE_FILE_LARGE_ADDRESS_AWARE

---------------------------------------------

Optional Header:
- File State: PE32+ (64-bit)
- Address of Entry Point: 0x00016620
- Image Base: 0x140000000
- Section Alignment: 4096
- File Alignment: 512
- Subsystem: Windows CUI
- Size of Image: 286 KBs
- Size of Headers: 1024 bytes

---------------------------------------------

Section Header:
Name         V. Size        V. Address     Data Raw Size     Data Raw Pointer       Characteristics        Permissions
----------------------------------------------------------------------------------------------------------------------
.text        0x000165EB     0x00001000     0x00016600        0x00000400             0x60000020             R-X
.rdata       0x0002941A     0x00018000     0x00029600        0x00016A00             0x40000040             R--
.data        0x000005F8     0x00042000     0x00000600        0x00040000             0xC0000040             RW-
.pdata       0x00000FFC     0x00043000     0x00001000        0x00040600             0x40000040             R--
.rsrc        0x000002B0     0x00044000     0x00000400        0x00041600             0x40000040             R--
.reloc       0x000000E8     0x00045000     0x00000200        0x00041A00             0x42000040             R--

---------------------------------------------

Data Directory:
1. Export Directory:
- Checking the Presence of the Directory.. Done!
- Checking Data inside the Directory.. Data Directory is Malformed!

2. Import Directory
- Checking the Presence of the Directory.. Done!
- Checking Data inside the Directory.. Done!

---------------------------------------------

EAT:
Skipped due to Non-Existence/Malformation!

---------------------------------------------

IAT:

DLL: KERNEL32.dll
Function / Ordinal                            Hint               IAT File Offset
--------------------------------------------------------------------------------
CreateFileW                                   0x00E9             0x00016A00
GetFileSizeEx                                 0x027B             0x00016A08
CloseHandle                                   0x00A0             0x00016A10
GetLastError                                  0x0290             0x00016A18
CreateFileMappingW                            0x00E6             0x00016A20
MapViewOfFile                                 0x0415             0x00016A28
UnmapViewOfFile                               0x0601             0x00016A30
GetModuleHandleW                              0x02A8             0x00016A38
SetUnhandledExceptionFilter                   0x05BB             0x00016A40
InitializeSListHead                           0x039D             0x00016A48
GetSystemTimeAsFileTime                       0x031D             0x00016A50
GetCurrentThreadId                            0x0249             0x00016A58
GetCurrentProcessId                           0x0245             0x00016A60
QueryPerformanceCounter                       0x0484             0x00016A68
IsProcessorFeaturePresent                     0x03BB             0x00016A70

...
---------------------------------------------
```

## Technical Concepts
### Memory-Mapped Files
Rather than reading the entire file into a manually allocated buffer, PE-Explorer uses Windows file mapping APIs to access the file through a mapped view. This allows the parser to inspect the file's structures using pointers and offsets.

### PE32 and PE32+
The tool identifies the PE format using the magic value in the optional header and handles the corresponding 32-bit or 64-bit header structures.

### Import and Export Tables
The import and export directories provide information about a PE file's dependencies and exported symbols.
- **Imports:** Functions or symbols required from external libraries.
- **Exports:** Functions or symbols made available to other modules.

## Limitations
PE-Explorer is an educational binary inspection tool, not a production-grade PE validator or malware scanner.

Malformed or unsupported PE files may not be handled correctly. Additional bounds checking and automated testing are needed before relying on the tool to process arbitrary untrusted files.

## Disclaimer
This project is intended for educational purposes and legitimate binary inspection. Only inspect files you are authorized to access.

The tool does not intentionally execute the supplied PE file.

## License
See the [LICENSE](./LICENSE) file for licensing information.