#include <Windows.h>
#include<iostream>
#include<winnt.h>
#define RVA_TO_VA(base, rva) ((PVOID)((ULONG_PTR)(base) + (ULONG_PTR)(rva)))

bool CopyHeaders(LPSTR fileData, LPVOID imageBase)
{
	PIMAGE_DOS_HEADER DosHeader = (PIMAGE_DOS_HEADER)fileData;
	PIMAGE_NT_HEADERS NtHeaders = (PIMAGE_NT_HEADERS)((ULONG_PTR)fileData + DosHeader->e_lfanew);
	RtlCopyMemory(imageBase, DosHeader, NtHeaders->OptionalHeader.SizeOfHeaders);
	return true;
}

void CopySections(LPSTR fileData, LPVOID imageBase)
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
bool FixIAT(LPSTR fileData, LPVOID imageBase)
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
				// // 提取Ordinal低16位，用MAKEINTRESOURCE传GetProcAddress（API内部区分序数），就是提取函数序号
				LPCSTR funcName = (LPCSTR)(OrigThunk->u1.Ordinal & 0xFFFF);
				Thunk->u1.Function = (ULONG_PTR)GetProcAddress(hDll, funcName);  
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
	//重定位需要什么 1. 需要修正的地址 2. 建议的加载基址 3. 实际加载的基址
	// 
	// 需要修正的地址在重定位表中即IMAGE_BASE_RELOCATION结构体中的TypeOffset的低12位中，建议的加载基址在NT头的Optional Header中的ImageBase字段，实际加载的基址就是imageBase参数

	//一个 PE文件只有一个 重定位表，但这个单一表内部确实是多个块的链式结构，每个块又包含多个重定位项
	
	PIMAGE_DOS_HEADER DosHeader = (PIMAGE_DOS_HEADER)imageBase;
	PIMAGE_NT_HEADERS NtHeaders = (PIMAGE_NT_HEADERS)((ULONG_PTR)imageBase + DosHeader->e_lfanew);
	ULONG_PTR delta = (ULONG_PTR)imageBase - NtHeaders->OptionalHeader.ImageBase;
	if (delta == 0) return TRUE;  // 无需重定位

	PIMAGE_DATA_DIRECTORY RelocDir = &NtHeaders->OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_BASERELOC]; //重定位表
	if (RelocDir->VirtualAddress == 0) return TRUE;  // 无重定位表

	//_IMAGE_DATA_DIRECTORY里面的VirtualAddress是当前重定位表的RVA，因此通过RVA加上imageBase就能得到重定位表的VA
	PIMAGE_BASE_RELOCATION RelocBlock = (PIMAGE_BASE_RELOCATION)((ULONG_PTR)imageBase + RelocDir->VirtualAddress);//第一个重定位块

	while (RelocBlock->VirtualAddress != 0)
	{
		DWORD entryCount = (RelocBlock->SizeOfBlock - sizeof(IMAGE_BASE_RELOCATION)) / sizeof(WORD); //计算当前重定位块中 重定位条目的个数，整个块的字节大小减去头部大小，再除以每个条目大小
		
		// 我当前的编译器中IMAGE_BASE_RELOCATION的TypeOffset被注释掉了，因此在计算relocData的时候不能直接使用RelocBlock->TypeOffset，而是需要通过计算得到
		PWORD relocData = (PWORD)((PBYTE)RelocBlock + sizeof(IMAGE_BASE_RELOCATION)); //当前重定位表的地址加上头的大小就是 重定位条目数组的起始地址

		for (DWORD i = 0; i < entryCount; i++)
		{
			WORD type = relocData[i] >> 12; //高4位是类型
			WORD offset = relocData[i] & 0xFFF; //低12位是偏移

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


LPVOID AllocMemery(LPSTR fileData)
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
		LPSTR fileData = new CHAR[dwFileSize];
		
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