#pragma once

#include <Windows.h>

bool ValidateArguments(int argc, int neededArgAmount);
int GetFileState(PIMAGE_NT_HEADERS32 ntHeaderPtr);