# 项目介绍

本项目是一个用C++实现的手动PE加载器，其主要作用是用于理解PE结构和PE加载流程，因此没有用任何高级的语法和算法，完全用最简单的代码来实现，为求结构清晰没有使用全局变量。

## 构建

1. 使用Visual Studio创建Win32控制台项目。
2. 将代码复制到`main.cpp`，将需要载入的exe文件名写入。
3. 配置项目为**Release x64**
4. 编译并生成

## 代码结构

- `AllocMemery()`: 根据PE的`SizeOfImage`分配RWX内存。
- `CopyHeaders()`: 复制PE头（DOS头 + NT头 + 节表）。
- `CopySections()`: 复制所有节区数据。
- `FixIAT()`: 解析导入表，调用`LoadLibraryA`和`GetProcAddress`填充IAT。
- `PerformRelocations()`: 处理基址重定位（计算delta并修补指针）。
- `main()`: 读取文件 → 分配内存 → 复制 → 修复IAT → 重定位 → 执行入口点。

## 参考文献

https://learn.microsoft.com/en-us/windows/win32/debug/pe-format

https://blog.csdn.net/dubingxin/article/details/149413431

https://blog.csdn.net/freeking101/article/details/102752048

https://blog.csdn.net/gongxie0235/article/details/138811470