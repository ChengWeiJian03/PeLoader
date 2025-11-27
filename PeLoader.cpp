#include <Windows.h>
#include<iostream>
#include<winnt.h>
#define RVA_TO_VA(base, rva) ((PVOID)((ULONG_PTR)(base) + (ULONG_PTR)(rva)))

bool CopyHeaders(LPWSTR fileData, LPVOID imageBase)
{
	PIMAGE_DOS_HEADER DosHeader = (PIMAGE_DOS_HEADER)fileData;
	PIMAGE_NT_HEADERS NtHeaders = (PIMAGE_NT_HEADERS)((ULONG_PTR)fileData + DosHeader->e_lfanew);
	RtlCopyMemory(imageBase, DosHeader, NtHeaders->OptionalHeader.SizeOfHeaders);
	return true;
}

void CopySections(LPWSTR fileData, LPVOID imageBase)
{
	PIMAGE_DOS_HEADER DosHeader = (PIMAGE_DOS_HEADER)fileData;
	PIMAGE_NT_HEADERS NtHeaders = (PIMAGE_NT_HEADERS)((ULONG_PTR)fileData + DosHeader->e_lfanew);

	PIMAGE_SECTION_HEADER SectionHeader = IMAGE_FIRST_SECTION(NtHeaders);

	DWORD dwSectionNumber = NtHeaders->FileHeader.NumberOfSections;
	for (DWORD i = 0; i < dwSectionNumber; i++)
	{
		RtlCopyMemory((PVOID)((ULONG_PTR)imageBase + SectionHeader->VirtualAddress), (PVOID)((ULONG_PTR)DosHeader + SectionHeader->PointerToRawData), (SectionHeader->SizeOfRawData));

		SectionHeader++;
	}

}
bool FixIAT(LPWSTR fileData, LPVOID imageBase)
{
	PIMAGE_DOS_HEADER DosHeader = (PIMAGE_DOS_HEADER)fileData;
	PIMAGE_NT_HEADERS NtHeaders = (PIMAGE_NT_HEADERS)((ULONG_PTR)fileData + DosHeader->e_lfanew);
	PIMAGE_DATA_DIRECTORY pImportDir = &NtHeaders->OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_IMPORT];
	if (pImportDir->VirtualAddress == 0) {
		return true;  // 无导入，成功
	}
	// 2. 遍历 IMAGE_IMPORT_DESCRIPTOR 数组
	PIMAGE_IMPORT_DESCRIPTOR pImportDesc = (PIMAGE_IMPORT_DESCRIPTOR)RVA_TO_VA(imageBase, pImportDir->VirtualAddress);  // 宏：((PVOID)((ULONG_PTR)base + rva))
	while (pImportDesc->Name != 0)
	{
		LPCSTR szDllName = (LPCSTR)RVA_TO_VA(imageBase, pImportDesc->Name);
		HMODULE hDll = LoadLibraryA(szDllName);
		if (hDll == NULL)
			return false;
		PIMAGE_THUNK_DATA Thunk = (PIMAGE_THUNK_DATA)((ULONG_PTR)imageBase + pImportDesc->FirstThunk);     // IAT (要写的目标)
		PIMAGE_THUNK_DATA OrigThunk = (PIMAGE_THUNK_DATA)((ULONG_PTR)imageBase + pImportDesc->OriginalFirstThunk);  // INT (只读源)

		while (OrigThunk->u1.AddressOfData != 0)
		{
			if (OrigThunk->u1.Ordinal & IMAGE_ORDINAL_FLAG)  // Ordinal导入 (高位标记)
			{
				// 提取Ordinal低16位，作为字符串传GetProcAddress (隐式MAKEINTRESOURCE)
				LPCSTR funcName = (LPCSTR)(OrigThunk->u1.Ordinal & 0xFFFF);
				Thunk->u1.Function = (ULONG_PTR)GetProcAddress(hDll, funcName);  // 正确！GetProcAddress支持ordinal
			}
			else  // 名称导入
			{
				// AddressOfData是RVA -> VA，指向IMAGE_IMPORT_BY_NAME
				PIMAGE_IMPORT_BY_NAME ImpByName = (PIMAGE_IMPORT_BY_NAME)((ULONG_PTR)imageBase + OrigThunk->u1.AddressOfData);
				// Name是ANSI字符串
				Thunk->u1.Function = (ULONG_PTR)GetProcAddress(hDll, ImpByName->Name);  // 解析函数地址
			}
			if (Thunk->u1.Function == 0) return FALSE;  // 失败返回
			Thunk++;      // IAT下一个
			OrigThunk++;  // INT下一个
		}
		pImportDesc++;  // 下一个DLL
	}
	return true;
}

//重定位

BOOL PerformRelocations(LPVOID imageBase)
{
	PIMAGE_DOS_HEADER DosHeader = (PIMAGE_DOS_HEADER)imageBase;
	PIMAGE_NT_HEADERS NtHeaders = (PIMAGE_NT_HEADERS)((ULONG_PTR)imageBase + DosHeader->e_lfanew);
	ULONG_PTR delta = (ULONG_PTR)imageBase - NtHeaders->OptionalHeader.ImageBase;
	if (delta == 0) return TRUE;  // 无需重定位

	PIMAGE_DATA_DIRECTORY RelocDir = &NtHeaders->OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_BASERELOC];
	if (RelocDir->VirtualAddress == 0) return TRUE;  // 无重定位表

	PIMAGE_BASE_RELOCATION RelocBlock = (PIMAGE_BASE_RELOCATION)((ULONG_PTR)imageBase + RelocDir->VirtualAddress);
	while (RelocBlock->VirtualAddress != 0)
	{
		DWORD entryCount = (RelocBlock->SizeOfBlock - sizeof(IMAGE_BASE_RELOCATION)) / sizeof(WORD);
		PWORD relocData = (PWORD)((PBYTE)RelocBlock + sizeof(IMAGE_BASE_RELOCATION));

		for (DWORD i = 0; i < entryCount; i++)
		{
			WORD type = relocData[i] >> 12;
			WORD offset = relocData[i] & 0xFFF;

			if (type == IMAGE_REL_BASED_ABSOLUTE) continue;  // 跳过

			ULONG_PTR* fixup = (ULONG_PTR*)((ULONG_PTR)imageBase + RelocBlock->VirtualAddress + offset);
			if (type == IMAGE_REL_BASED_HIGHLOW || type == IMAGE_REL_BASED_DIR64)  // x86 或 x64
			{
				*fixup += delta;
			}
			// 可扩展其他类型，如 ARM 等
		}

		RelocBlock = (PIMAGE_BASE_RELOCATION)((PBYTE)RelocBlock + RelocBlock->SizeOfBlock);
	}

	return TRUE;

}


LPVOID AllocMemery(LPWSTR fileData)
{
	//根据NT Headers->Optional Header->Size of image 来决定申请多大的内存
	PIMAGE_DOS_HEADER DosHeader = (PIMAGE_DOS_HEADER)fileData;
	//计算NT头
	PIMAGE_NT_HEADERS NtHeaders = (PIMAGE_NT_HEADERS)((ULONG_PTR)fileData + DosHeader->e_lfanew);
	//通过NT头计算大小
	LPVOID imageBase = VirtualAlloc(NULL, NtHeaders->OptionalHeader.SizeOfImage, MEM_COMMIT | MEM_RESERVE, PAGE_EXECUTE_READWRITE);
	if (!imageBase)
		return nullptr;
	return imageBase;
}

int main()
{
	//读取文件
	LPCSTR filename = "test.exe";
	HANDLE hFile = CreateFileA(filename, GENERIC_READ, FILE_SHARE_READ, NULL, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, 0);
	if (hFile)
	{
		DWORD dwFileSize = GetFileSize(hFile, NULL);
		LPWSTR fileData = new WCHAR[dwFileSize];
		if (fileData)
		{
			RtlZeroMemory(fileData, dwFileSize);
			DWORD dwReadSize = 0;
			if (ReadFile(hFile, fileData, dwFileSize, &dwReadSize, NULL))
				std::cout << "文件加载成功";
			else
				std::cout << "文件加载失败";
			LPVOID imageBase = AllocMemery(fileData);

			MEMORY_BASIC_INFORMATION mbi;
			SIZE_T querySize = VirtualQuery(imageBase, &mbi, sizeof(mbi));
			if (querySize == sizeof(mbi)) {
				printf("查询区域大小: 0x%zX (%zu 字节)\n", mbi.RegionSize, mbi.RegionSize);
				// mbi.RegionSize == allocSize（正常情况下）
				printf("状态: %s, 保护: 0x%X\n",
					(mbi.State == MEM_COMMIT ? "已提交" : "预留"), mbi.Protect);
			}
			else {
				printf("查询失败\n");
			}
			CopyHeaders(fileData, imageBase);
			CopySections(fileData, imageBase);
			std::cout << "重定位前的imageBase是" << imageBase << std::endl;
			FixIAT(fileData, imageBase);
			PerformRelocations(imageBase);
			std::cout << "重定位后的imageBase是" << imageBase << std::endl;
			PIMAGE_DOS_HEADER DosHeader = (PIMAGE_DOS_HEADER)imageBase;
			PIMAGE_NT_HEADERS NtHeaders = (PIMAGE_NT_HEADERS)((ULONG_PTR)imageBase + DosHeader->e_lfanew);
			typedef VOID(*EntryPoint)();
			EntryPoint entry = (EntryPoint)((ULONG_PTR)imageBase + NtHeaders->OptionalHeader.AddressOfEntryPoint);
			entry();
		}
		CloseHandle(hFile);
		hFile = NULL;
	}


	return 0;
}