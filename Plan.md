# Plan
This document will be used to plan this software.

## What is PE-Explorer
PE-Explorer is a CLI tool that inspects Windows PE files (.exe, .dll, ...) and prints a report contianing key details of the file

## Features:
PE-Explorer will:
- Accept a PE file path through command-line arguments
- Open the file to inspect it
- Explore the DOS Header, validate its data
- Explore the NT Header, validate its data
- Explore the COFF (File Header)
- Identify if the file is PE32 or PE32+
- Explore the Optional Header
- Explore the Sections Header, Enumerating each section
- Find the Data Directory List
- Parse EAT and IAT

The program will print any findings or errors throughout each step.

## Optional Features:
- Save the report as a JSON file

## Implementation Plan:
1) Command-Line Arguments:
	- Check if argc is equal to 2. Continue if it is, print an error and exit if not
2) Opening the File:
	- Use CreateFileW passing the GENERIC_READ, FILE_SHARE_READ and OPEN_EXISTING flags with it.
		- If it returned a HANDLE, then it succeeded and we can continue
		- If it returned INVALID_HANDLE_VALUE, then it didn't succeed and we have to print an error message and exit
3) Get File Size:
	- Use GetFileSizeEx to retrieve the file size for later
	- Print the file size on success and error on failure
4) Maping the File to Memory:
	A. Create a file mapping object using CreateFileMappingW. This function creates a kernel object representing the mapped region.
		- If it returns a HANDLE, then it succeeded and we can continue
		- If it returned NULL, then it failed and we have to print an error message and exit
	B. Map a view into memory using MapViewOfFile. This function takes the map object HANDLE and maps a view of the file directly into the program's virtual address space.
		- If it returns an LPVOID pointer, then it succeeded and we can continue!
		- If it returns NULL, then it failed and we have to print an error message and exit
		- Convert the LPVOID pointer to a BYTE* one, and this will be the base pointer that we'll use later
5) DOS Header:
	- Define a pointer variable of type IMAGE_DOS_HEADER and assign the BYTE base address to it
	- Validate the signature of the DOS Header by checking if its e_magic variable is equal to the IMAGE_DOS_SIGNATURE macro.
		- If it is equal, then move to the next step
		- If it's not, then print an error message and exit
	- Validate the DOS's e_lfanew attribute through the following checks, print an error message and exit if any of them exist:
		- e_lfanew < 64
		- e_lfanew % 4 != 0
		- e_lfanew + sizeof(IMAGE_NT_HEADERS32) > UINT32_MAX
		- e_lfanew + sizeof(IMAGE_NT_HEADERS32) > File Size
6) NT Headers:
	- Define a pointer variable of type IMAGE_NT_HEADERS32 and assign it to (base pointer + e_lfanew).
	- Validate NT's signature by comapring it to 0x4550.
		- Continue if it matches.
		- Print an error and exit if doesn't.
7) COFF (File Header):
	- Print key data such as:
		- Machine
		- Number Of Sections
		- Time Date Stamp
		- Characteristics
8) Optional Header:
	- Print the File State (PE32 / PE32+)
	- Based on the state of the file:
		- print key data such as:
			- Address of Entry Point
			- Image Base
			- Section Alignment
			- File Alignment
			- Subsystem
			- Size of Image
			- Size of Headers
9) Section Header:
	- Define a pointer variable of type IMAGE_SECTION_HEADER and give it a value of IMAGE_FIRST_SECTION(NT Headers Pointer)
	- Loop through the sections and for each print key data such as:
		- Name
		- Virtual Address
		- Virtual Size
		- Size of Raw Data
		- Pointer to Raw Data
		- Characteristics
10) Data Directory:
	- Check if Optional Header's NumberofRvaAndSizes is big enough by checking if:
		- NumberOfRvaAndSizes > IMAGE_DIRECTORY_ENTRY_EXPORT. If it is, then the export directory exists
		- NumberOfRvaAndSizes > IMAGE_DIRECTORY_ENTRY_IMPORT. If it is, then the import directory exists
	- Define a variable of type IMAGE_DATA_DIRECTORY to copy the Export Directory Entry
	- Define a variable of type IMAGE_DATA_DIRECTORY to copy the Import Directory Entry
	- Each variable will have 2 data that we need later:
		- Virtual Address (RVA of the directory)
		- Size (Size of the directory in bytes)
11) Convert RVA to File Offset:
	- we'll encounter a lot of RVAs while working with EAT and IAT.
	- RVA is a Relative Virtual Address, to access the data, we need the real address. Since we're working with files instead of running processes, the real address is called "File Offset".
	- File Offset = (RVA - Section's Virtual Address) + Section's Pointer to Raw Data
	- To make it easier, I'll make a RVA to File Offset Converter function. The function will:
		- Receive the:
			- RVA
			- File Size
			- Optional Header's Size of Headers
			- Sections (the pointer variable we've created at step 8 that the First Section as its value)
			- File Header's Number of Sections
			- file Offset (out)
		- Return a boolean value
		- First check whether RVA is less than the size of headers, if it's not, move to the next major step. If it is:
			- check if the RVA is >= file size.
				- If it is, then there is no conversion and the function returns false.
				- If it's not, then the file offset is the same as the RVA and the function returns true.
		- Next, loop through every section where i < number of sections, at each iteration:
			- Check whether RVA >= Section's Virtual Adddress AND RVA < (Section's Virtual Address + Section's Size of Raw Data).
				- If it is:
					- Check if Section's Pointer to Raw Data +  Section's Size of Raw Data <= file size.
						- If it is:
							- offset = (RVA - Section's Virtual Address) + Section's Pointer to Raw Data
							- Make sure the resulting offset is inside the file by:
								- checking if calculated offset < file size. If it's not, return false
								- checking if offset < (Section's Pointer to Raw Data + Section's Size of Raw Data). If it's not, return false
							- If they match, assign the offset to the file offset variable, and return true
		- If the loop ended with no section chosen then return false.
12) EAT:
	- Take the Export Directory Entry and check its variables (Virtual Address and Size):
		- If all of the variables are 0, then the program doesn't have an Export Directory and we can skip the EAT part
		- If either of the variables are 0, then we have a malformed Export Directory and we can skip the EAT part
		- If both aren't 0, then an Export Directory exists and we can continue
	- Convert the Export Directory's Virtual Address to File Offset
	- Define a variable of type IMAGE_EXPORT_DIRECTORY and assign the converted address to it.
		- This structure contains information about the exports provided by the current PE file.
		- Some of the important information from this structure are:
			- Name
			- Base
			- Number of Functions
			- Number of Names
			- Address of Functions
			- Address of Names
			- Address of Name Ordinals
	- Convert Address of Functions from RVA to File Offset and assign it to a DWORD array variable (EAT)
	- Convert Address of Names from RVA to File Offset and assign it to a DWORD array variable (ENPT)
	- Convert Address of Names Ordinals from RVA to File Offset and assign it to a WORD array variable (EOT)
	- Enumerate EAT's entries with a for loop where i < Number of Functions. For each entry:
		- Calculate its public ordinal using the formula: base + i (EAT current index)
		- Loop through the EOT table where j < Number of Names.
			- Compare if EOT[j] == i
			- If it is, then the function has a name, and doesn't otherwise
		- If it does have a name:
			- Save the name RVA by accessing ENPT[j]
			- Save the EAT's RVA by accessing EAT[i]
			- Convert both of these to file offset
		- If it doesn't have a name then:
			- Public Ordinal is the function's ordinal
			- EAT's RVA is still EAT[i]
		- Print the data: Function Name (if available), ordinal, and function's address
13) IAT:
	- Check the Import Directory Entry and check its variables:
		- If both are 0, then we don't have an Import Directory and we can skip the analysis
		- If 1 of them are 0, then the Import Directory is malformed and we can skip the analysis
		- If both are non-zero, then the Import Directory exist and we can continue with the scan
	- Convert the Virtual Address to a File Offset
	- Define an array variable of type IMAGE_IMPORT_DESCRIPTOR and assign the converted address to it
		- Each item of this array is an Image Descriptor field (which basically represent a DLL) which contain key data such as:
			- Name: RVA to the DLL's name
			- OriginalFirstThunk: RVA of the Import Lookup Table (ILT)
			- FirstThunk: RVA of the Import Address Table (IAT)
	- Loop through the array while all item's fields are not equal to 0 AND within the Import Directory's Size variable. For each iteration:
		- Read the Name, OriginalFirstThunk and FirstThunk RVAs
		- Check if OriginalFirstThunk is equal to 0
			- If it is: Don't convert it to file offset in the later step and use FirstThunk for the lookup instead 
			- If it's not: continue
		- Convert the fields to file offsets:
			- Name is a null-terminated string
			- ILT is an array of IMAGE_THUNK_DATA entries
			- IAT is an array of IMAGE_THUNK_DATA entries
		- Print the DLL's Name
		- Loop through the ILT (or IAT if ILT was discarded) while an item is not equal to 0. At each iteration:
			- use IMAGE_THUNK_DATA32 or IMAGE_THUNK_DATA64 (depends on the PE file) to check if the item is an ordinal or not
				- If it is, extract and print it
				- If it's not, then the entry is an RVA to IMAGE_IMPORT_BY_NAME:
					- convert the RVA to file offset
					- assign it to a IMAGE_IMPORT_BY_NAME variable which contains:
						- Hint
						- Null-terminated name
					- Print the data
			- If the ILT wasn't discarded add the following to the loop:
				- for each ILT item, also check the IAT item with it but for the IAT:
					- To move through IAT we need count the item's offset. So each item will be:
						- IAT Item File Offset = IAT File Offset + (i * size of (IMAGE_THUNK_DATA32 (or 64 depends on the PE File))
					- Read the data
					- print it
	- Report Example:
		- DLL: KERNEL32.dll
		- `-----------------`
			- Function       IAT File Offset
			- CreateFileW    0x1200

## File-Structure Plan:
### main:
- Call ValidateArguments and check the result
- Call CreateFileW to get a HANDLE on the file, validate the result
- Call GetFileSizeEx to get the size of the file, validate the result
- Call CreateFileMappingW to get a HANDLE of File Map, validate the result
- Call MapViewOfFile to get LPVOID of the map view, validate the result
- Convert the LPVOID of Map View to BYTE*
- Call DosHeaderParser to get the DOS Header's Ptr, validate the result
- Call NtHeaderParser to get the NT Header's Ptr, validate the result
- Call FileHeaderParser
- Call GetFileState to determine the file state, validate the result
- Call OptionalHeaderParser
- Call SectionHeaderParser to get the Section Header's Ptr, validate the result

~~- Call IsExportDirectoryPresent and validate the result~~
~~- Call IsImportDirectoryPresent and validate the result~~
~~- Create the exportDirectoryEntry field~~
~~- Create the importDirectoryEntry field~~

- Call GetExportDirectory and validate the result
- Call GetImportDirectory and validate the result
- Call EatParser and validate the result
- Call IatParser and validate the result
- Exit

### utilities.cpp:
- bool ValidateArguments(int argc, int neededArgAmount)
	- check if we have the correct amount of arguments
	- return true if the amount is correct and false otherwise
- int GetFileState(PIMAGE_NT_HEADERS32 ntHeaderPtr)
	- Using the magic field in the Optional Header:
		- 0 if PE32
		- 1 if PE32+
		- -1 if other

(~~- bool IsExportDirectoryPresent(PIMAGE_NT_HEADERS32 ntHeaderPtr)~~)
	(~~- Check if Optional Header's NumberOfRvaAndSizes > IMAGE_DIRECTORY_ENTRY_EXPORT~~)
	(~~- return true if yes, false otherwise~~)
(~~- bool IsImportDirectoryPresent(PIMAGE_NT_HEADERS32 ntHeaderPtr)~~)
	(~~- Check if Optional Header's NumberOfRvaAndSizes > IMAGE_DIRECTORY_ENTRY_IMPORT~~)
	(~~- return true if yes, false otherwise~~)

### pe_parser.cpp:
- PIMAGE_DOS_HEADER DosHeaderParser(BYTE* basePointer, LARGE_INTIGER fileSize)
	- creates the DOS Header's Ptr
	- Checks the magic
	- Checks the e_lfanew
	- Print any data/errors
	- returns the DOS Header's Ptr on success, and NULL otherwise
- PIMAGE_NT_HEADERS32 NtHeaderParser(BYTE* basePointer, PIMAGE_DOS_HEADER dosHeaderPtr)
	- Creates the NT Header's Ptr
	- Check the signature
	- Print any data/errors
	- Returns the NT Header's Ptr on success, and NULL otherwise
- void FileHeaderParser(PIMAGE_NT_HEADERS32 ntHeaderPtr)
	- Print key data

(~~- template \<typename NtHeaderT\>~~)
	(~~- bool OptionalHeaderParser(NtHeaderT ntHeaderPtr, int fileState)~~)
		(~~- Validate if the type is correct using static_assert~~)
		(~~- print key data/errors~~)

- void OptionalHeaderParser(PIMAGE_NT_HEADERS32 ntHeaderPtr)
- void OptionalHeaderParser(PIMAGE_NT_HEADERS64 ntHeaderPtr)
	- Print Key data
- PIMAGE_SECTION_HEADER SectionHeaderParser(PIMAGE_NT_HEADER32 ntHeaderPtr)
	- Create the Section Header's Ptr
	- Loop through the sections and print key data
	- return the Section Header's Ptr on success or NULL if there was any errors
- PIMAGE_DATA_DIRECTORY GetDataDirectory(PIMAGE_NT_HEADERS32 ntHeaderPtr, int fileState, DWORD dataDirectoryIndex)
	- Checks the file state
		- if the state is PE32, it works with the given ntHeaderPtr
		- if the state is PE32+, it converts the given ntHeaderPtr to a 64-bit version and continues
	- Checks if Optional Header's NumberOfRvaAndSizes > dataDirectoryIndex
		- if not, the function returns NULL
		- if it is, continue
	- creates the DataDirectory with the requested index
	- Checks if VirtualSize and Size are 0 or not
		- If any is 0, return NULL
		- if they are non-zero, continue
	- return the Data Directory
- bool EatParser(IMAGE_DATA_DIRECTORY exportDirectory)
	- See Implementation Plan Step 12
- bool IatParser(IMAGE_DATA_DIRECTORY importDirectory)
	- See Implementation Plan Step 13

### Helper Functions in pe_parser.cpp (in an empty namespace to keep them private):
- Function to convert the File Header's Time Date Stamp
- Function to convert the File Header's Characteristics
- Function to convert the Optional Header's Subsystem
- Function to convert the Section's Characteristics
- bool RvaToFileOffset(DWORD Rva, LARGE_INTEGER fileSize, DWORD sizeOfHeaders, PIMAGE_SECTION_HEADER sectionHeaderPtr, WORD numberOfSections, DWORD fileOffset)