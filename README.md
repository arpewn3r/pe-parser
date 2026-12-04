<p align="center">
  <img width="400" height="205" alt="pe-parser-logo" src="https://github.com/user-attachments/assets/b6473512-05bd-4415-bf4d-c91c11d7879b" />
</p>

# pe-parser

Command-line PE32 / PE32+ parser written in C++ with no external dependencies.

## Features

- DOS, COFF, Optional Header (PE32 / PE32+), Data Directories
- PE checksum verification and per-section Shannon entropy calculation
- MSVC Rich header decoding (XOR key, ProdID / BuildID)
- Imports, Delay-Load Imports, and Exports (including forwarded exports)
- Debug directory (CodeView RSDS/NB10 PDB info, REPRO timestamp detection)
- TLS directory and callbacks
- Load Config (SecurityCookie, SafeSEH, GuardCF)
- Base Relocations, Resources (`VS_FIXEDFILEINFO` version extraction), Authenticode certificate table, and .NET CLR header

## Build

Open `pe-parser.sln` in Visual Studio (MSVC x64/x86) and build, or compile from Developer Command Prompt:

```bat
mkdir obj 2>nul
cl /nologo /W3 /O2 /EHsc /MD /sdl /permissive- /Fo:obj\ pe-parser.cpp pe_parser.cpp pe_print.cpp /Fe:pe-parser-x64.exe
```

## Usage

```text
usage: pe-parser-x64.exe <pe_file> [options]

Options:
  -a, --all        dump everything (no truncation)
  -h, --headers    DOS, COFF, Optional headers & data dirs
  -s, --sections   section table + entropy
  -i, --imports    full import & delay-load tables
  -e, --exports    full export table
  -d, --debug      debug directory / PDB info
  -r, --resources  resource summary + version info
  -t, --tls        TLS directory & callbacks
  --rich           Rich header
  --reloc          base relocations (full block list)
  --loadcfg        load config directory
  --sec            Authenticode / security certs
  --clr            .NET CLR header
  --no-color       disable colored output
  --help           show this help
```

## Example output

<details>
<summary>Notepad.exe --all</summary>

```text
> pe-parser-x64.exe Notepad.exe --all

=== FILE OVERVIEW ===
  Path        : Notepad.exe
  Size        : 1610288 bytes (1.54 MB)
  Format      : PE32+ (64-bit) (EXE)
  Machine     : 0x8664 (x64 (AMD64))
  Timestamp   : 0x66DB9A0F (07.09.2024 00:10:55 UTC)
  FileVersion : 11.2407.9.0 (Product: 11.2407.9.0)
  Overlay     : offset 0x00186A00, 10288 bytes (10.05 KB) (Authenticode signature)

=== DOS HEADER ===
  e_magic     : 0x5A4D ("MZ")
  e_lfanew    : 0x00000120 (NT headers offset)
  e_cp / e_cblp : 3 pages / 144 last bytes

=== COFF FILE HEADER ===
  Machine              : 0x8664 (x64 (AMD64))
  NumberOfSections     : 6
  TimeDateStamp        : 0x66DB9A0F (07.09.2024 00:10:55 UTC)
  PointerToSymbolTable : 0x00000000 (NumSymbols: 0)
  SizeOfOptionalHeader : 0x00F0 (240 bytes)
  Characteristics      : 0x0022 [EXECUTABLE_IMAGE | LARGE_ADDRESS_AWARE]

=== OPTIONAL HEADER ===
  Magic                : 0x020B (PE32+)
  LinkerVersion        : 14.41
  EntryPoint           : 0x000C59A0 (file off: 0x000C4DA0, sec: .text)
  ImageBase            : 0x0000000140000000
  BaseOfCode           : 0x00001000
  SectionAlignment     : 0x00001000  | FileAlignment : 0x00000200
  SizeOfImage          : 0x0018D000  | SizeOfHeaders : 0x00000400
  SizeOfCode           : 0x000D6800  | InitData: 0x000B1400 | UninitData: 0x00000000
  OS / Subsys / Image  : 6.0 / 6.0 / 0.0
  Subsystem            : 2 (Windows GUI)
  DllCharacteristics   : 0xC160 [HIGH_ENTROPY_VA | ASLR | DEP/NX | GUARD_CF | TS_AWARE]
  CheckSum             : 0x001912B6 (valid)
  Stack Reserve/Commit : 0x100000 / 0x1000
  Heap  Reserve/Commit : 0x100000 / 0x1000
  DataDirectories      : 16

=== DATA DIRECTORIES ===
  Idx Name           RVA/Off    FileOff    Size       Section
  --- -------------- ---------- ---------- ---------- --------
  1   Import         0x0014BC68 0x0014A868 0x00000294 .rdata
  2   Resource       0x0017C000 0x00176E00 0x0000E550 .rsrc
  3   Exception      0x00171000 0x0016CC00 0x0000A0F8 .pdata
  4   Security       0x00186A00 0x00186A00 0x00002830 (raw file off)
  5   BaseReloc      0x0018B000 0x00185400 0x00001500 .reloc
  6   Debug          0x00120130 0x0011ED30 0x00000054 .rdata
  9   TLS            0x00120200 0x0011EE00 0x00000028 .rdata
  10  LoadConfig     0x0011FFF0 0x0011EBF0 0x00000140 .rdata
  12  IAT            0x000D8000 0x000D6C00 0x00001158 .rdata

=== RICH HEADER ===
  Offset: 0x0080  | XOR Key: 0x8D159B31  | Entries: 14
  ProdID Build    Count    Tool
  ------ -------- -------- ----------------
  259    33808    4        MASM
  260    33808    10       UTC C
  261    33808    45       UTC C++
  257    33808    8        Implib
  260    34120    1        UTC C
  260    30795    2        UTC C
  262    30795    1        UTC C (LTCG)
  147    30729    50       MASM
  257    30795    9        Implib
  1      0        576      Import0
  265    34120    59       AliasObj
  255    34120    1        Resource (Cvtres)
  151    0        1        MSVC Tool
  258    34120    1        Linker

=== SECTIONS ===
  Name     VirtAddr   VirtSize   RawPtr     RawSize    Entropy Perm Flags
  -------- ---------- ---------- ---------- ---------- ------- ---- --------------------
  .text    0x00001000 0x000D669B 0x00000400 0x000D6800   6.36  r-x  CODE
  .rdata   0x000D8000 0x000783B4 0x000D6C00 0x00078400   5.96  r--  IDATA
  .data    0x00151000 0x0001F0B0 0x0014F000 0x0001DC00   4.93  rw-  IDATA
  .pdata   0x00171000 0x0000A0F8 0x0016CC00 0x0000A200   6.05  r--  IDATA
  .rsrc    0x0017C000 0x0000E550 0x00176E00 0x0000E600   6.00  r--  IDATA
  .reloc   0x0018B000 0x00001500 0x00185400 0x00001600   5.32  r--  IDATA DISC

=== IMPORTS ===
  Total: 32 DLL(s), 523 function(s)

  SHLWAPI.dll (5 imports)
    [hint 0x0061] PathIsFileSpecW
    [hint 0x004B] PathFindExtensionW
    [hint 0x0049] PathFileExistsW
    [hint 0x0065] PathIsNetworkPathW
    [hint 0x0166] UrlEscapeW

  KERNEL32.dll (115 imports)
    [hint 0x019B] GetCurrentProcessId
    [hint 0x0335] MapViewOfFile
    [hint 0x0072] CreateFileMappingW
    [hint 0x0358] OpenProcess
    [hint 0x00C9] DuplicateHandle
    [hint 0x019A] GetCurrentProcess
    [hint 0x0093] CreateSymbolicLinkW
    [hint 0x03D9] RtlCaptureContext
    [hint 0x03E0] RtlLookupFunctionEntry
    [hint 0x01C3] GetFileInformationByHandleEx
    [hint 0x033E] MoveFileExW
    [hint 0x0226] GetProcessId
    [hint 0x0044] CloseThreadpoolTimer
    [hint 0x0068] CreateEventExW
    [hint 0x0499] UnmapViewOfFile
    [hint 0x03E7] RtlVirtualUnwind
    [hint 0x04DE] WideCharToMultiByte
    [hint 0x0324] LocalAlloc
    [hint 0x04EF] WriteFile
    [hint 0x01C1] GetFileAttributesW
    [hint 0x0075] CreateFileW
    [hint 0x0414] SetEndOfFile
    [hint 0x0257] GetSystemTimeAsFileTime
    [hint 0x032E] LocalUnlock
    [hint 0x00B5] DeleteFileW
    [hint 0x01BE] GetFileAttributesExW
    [hint 0x00CB] EncodePointer
    [hint 0x01C2] GetFileInformationByHandle
    [hint 0x04BD] WaitForThreadpoolTimerCallbacks
    [hint 0x04BA] WaitForSingleObject
    [hint 0x041A] SetEvent
    [hint 0x02CC] InitializeSListHead
    [hint 0x0059] CopyFileW
    [hint 0x01D3] GetFullPathNameW
    [hint 0x0492] TrySubmitThreadpoolCallback
    [hint 0x00C0] DeviceIoControl
    [hint 0x0002] RegisterApplicationRestart
    [hint 0x001B] AreFileApisANSI
    [hint 0x0321] LoadLibraryW
    [hint 0x0300] K32GetModuleFileNameExW
    [hint 0x0149] GetACP
    [hint 0x0320] LoadLibraryExW
    [hint 0x0297] GetWindowsDirectoryW
    [hint 0x0422] SetFileInformationByHandle
    [hint 0x038E] QueryPerformanceCounter
    [hint 0x039A] RaiseException
    [hint 0x02D2] InterlockedPushEntrySList
    [hint 0x0123] FindNextFileW
    [hint 0x00A8] DebugBreak
    [hint 0x0081] CreateMutexExW
    [hint 0x035A] OpenSemaphoreW
    [hint 0x04BB] WaitForSingleObjectEx
    [hint 0x03BF] ReleaseMutex
    [hint 0x01F0] GetModuleHandleExW
    [hint 0x0115] FindFirstFileExW
    [hint 0x03C3] ReleaseSemaphore
    [hint 0x008F] CreateSemaphoreExW
    [hint 0x0064] CreateDirectoryW
    [hint 0x01EC] GetModuleFileNameA
    [hint 0x01DD] GetLocaleInfoEx
    [hint 0x013D] FormatMessageA
    [hint 0x02AC] GlobalUnlock
    [hint 0x02A7] GlobalLock
    [hint 0x032A] LocalLock
    [hint 0x0344] MultiByteToWideChar
    [hint 0x003B] CloseHandle
    [hint 0x0343] MulDiv
    [hint 0x01F1] GetModuleHandleW
    [hint 0x021E] GetProcAddress
    [hint 0x0196] GetCurrentPackageFullName
    [hint 0x04A5] VerSetConditionMask
    [hint 0x04A8] VerifyVersionInfoW
    [hint 0x0366] ParseApplicationUserModelId
    [hint 0x0465] SetThreadpoolTimer
    [hint 0x0190] GetCurrentApplicationUserModelId
    [hint 0x02B5] HeapFree
    [hint 0x03C1] ReleaseSRWLockExclusive
    [hint 0x0000] AcquireSRWLockExclusive
    [hint 0x0166] GetCommandLineW
    [hint 0x0224] GetProcessHeap
    [hint 0x02B1] HeapAlloc
    [hint 0x0069] CreateEventW
    [hint 0x040F] SetCurrentDirectoryW
    [hint 0x02A3] GlobalFree
    [hint 0x012D] FindResourceW
    [hint 0x0477] SizeofResource
    [hint 0x0333] LockResource
    [hint 0x0323] LoadResource
    [hint 0x029E] GlobalAlloc
    [hint 0x0287] GetUserDefaultUILanguage
    [hint 0x01DE] GetLocaleInfoW
    [hint 0x01DB] GetLocalTime
    [hint 0x01A4] GetDateFormatW
    [hint 0x027D] GetTimeFormatW
    [hint 0x04B1] VirtualQuery
    [hint 0x047A] SleepConditionVariableSRW
    [hint 0x010F] FindClose
    [hint 0x0118] FindFirstFileW
    [hint 0x0240] GetStartupInfoW
    [hint 0x0099] CreateThreadpoolTimer
    [hint 0x004B] CompareStringOrdinal
    [hint 0x04C2] WakeAllConditionVariable
    [hint 0x0430] SetLastError
    [hint 0x01DA] GetLastError
    [hint 0x02DD] IsDebuggerPresent
    [hint 0x013E] FormatMessageW
    [hint 0x011E] FindNLSString
    [hint 0x019F] GetCurrentThreadId
    [hint 0x0360] OutputDebugStringW
    [hint 0x0328] LocalFree
    [hint 0x02E3] IsProcessorFeaturePresent
    [hint 0x0485] TerminateProcess
    [hint 0x046B] SetUnhandledExceptionFilter
    [hint 0x0496] UnhandledExceptionFilter
    [hint 0x0142] FreeLibrary

  USER32.dll (117 imports)
    [hint 0x026C] SetWindowTextW
    [hint 0x0237] SetDlgItemTextW
    [hint 0x00DB] GetDlgCtrlID
    [hint 0x023A] SetFocus
    [hint 0x00DC] GetDlgItem
    [hint 0x008F] EndDialog
    [hint 0x0069] DialogBoxParamW
    [hint 0x0156] GetDpiForWindow
    [hint 0x0060] DestroyAcceleratorTable
    [hint 0x00C6] GetClientRect
    [hint 0x01D5] PostMessageW
    [hint 0x0182] IsIconic
    [hint 0x023B] SetForegroundWindow
    [hint 0x00F3] GetKeyboardState
    [hint 0x010E] GetNextDlgTabItem
    [hint 0x026F] SetWindowsHookExW
    [hint 0x0011] CallNextHookEx
    [hint 0x00C4] GetClassNameW
    [hint 0x011D] GetProcessDefaultLayout
    [hint 0x0040] CopyRect
    [hint 0x007D] DrawIconEx
    [hint 0x01D8] PostThreadMessageW
    [hint 0x012F] GetSysColor
    [hint 0x027E] SystemParametersInfoW
    [hint 0x00A4] EnumWindows
    [hint 0x0224] SetActiveWindow
    [hint 0x0254] SetScrollInfo
    [hint 0x0129] GetScrollInfo
    [hint 0x0289] TranslateAcceleratorW
    [hint 0x0248] SetParent
    [hint 0x004F] CreateWindowExW
    [hint 0x0034] ClientToScreen
    [hint 0x00E6] GetGUIThreadInfo
    [hint 0x0269] SetWindowRgn
    [hint 0x0133] GetSystemMetricsForDpi
    [hint 0x021B] SendDlgItemMessageW
    [hint 0x00E2] GetDpiForSystem
    [hint 0x00D7] GetDesktopWindow
    [hint 0x0083] DrawTextExW
    [hint 0x0049] CreateDialogParamW
    [hint 0x0154] GetWindowTextW
    [hint 0x0153] GetWindowTextLengthW
    [hint 0x017E] IsDialogMessageW
    [hint 0x01D1] PeekMessageW
    [hint 0x024B] SetProcessDefaultLayout
    [hint 0x0199] LoadImageW
    [hint 0x0197] LoadIconW
    [hint 0x010C] GetMonitorInfoW
    [hint 0x01BB] MonitorFromWindow
    [hint 0x014C] GetWindowPlacement
    [hint 0x002C] CharUpperW
    [hint 0x0267] SetWindowPlacement
    [hint 0x0110] GetParent
    [hint 0x0252] SetRect
    [hint 0x0140] GetWindow
    [hint 0x0266] SetWindowLongW
    [hint 0x01BC] MoveWindow
    [hint 0x00A5] EqualRect
    [hint 0x00DF] GetDlgItemTextW
    [hint 0x00F0] GetKeyboardLayoutList
    [hint 0x0021] CharNextW
    [hint 0x0216] ScreenToClient
    [hint 0x00EF] GetKeyboardLayout
    [hint 0x014A] GetWindowLongPtrW
    [hint 0x0043] CreateAcceleratorTableW
    [hint 0x00D4] GetCursorPos
    [hint 0x01AF] MapWindowPoints
    [hint 0x0155] GetWindowThreadProcessId
    [hint 0x005C] DefWindowProcW
    [hint 0x00E4] GetFocus
    [hint 0x00E5] GetForegroundWindow
    [hint 0x0268] SetWindowPos
    [hint 0x01D6] PostQuitMessage
    [hint 0x0213] RemovePropW
    [hint 0x01F9] RedrawWindow
    [hint 0x0091] EndPaint
    [hint 0x000C] BeginPaint
    [hint 0x018F] KillTimer
    [hint 0x025C] SetTimer
    [hint 0x00AA] FillRect
    [hint 0x0130] GetSysColorBrush
    [hint 0x014B] GetWindowLongW
    [hint 0x00EE] GetKeyState
    [hint 0x017B] IsChild
    [hint 0x0036] CloseClipboard
    [hint 0x017C] IsClipboardFormatAvailable
    [hint 0x01C5] OpenClipboard
    [hint 0x01FC] RegisterClassExW
    [hint 0x0251] SetPropW
    [hint 0x0265] SetWindowLongPtrW
    [hint 0x0221] SendMessageW
    [hint 0x0065] DestroyWindow
    [hint 0x01DB] PtInRect
    [hint 0x0287] TrackPopupMenuEx
    [hint 0x018E] IsZoomed
    [hint 0x0131] GetSystemMenu
    [hint 0x008A] EnableMenuItem
    [hint 0x014D] GetWindowRect
    [hint 0x01B9] MonitorFromPoint
    [hint 0x025A] SetThreadDpiAwarenessContext
    [hint 0x020D] ReleaseDC
    [hint 0x00D5] GetDC
    [hint 0x029B] UpdateWindow
    [hint 0x0170] InvalidateRect
    [hint 0x0255] SetScrollPos
    [hint 0x0231] SetCursor
    [hint 0x0274] ShowWindow
    [hint 0x008D] EnableWindow
    [hint 0x00B3] GetActiveWindow
    [hint 0x018D] IsWindowVisible
    [hint 0x010A] GetMessageW
    [hint 0x028B] TranslateMessage
    [hint 0x006C] DispatchMessageW
    [hint 0x0181] IsHungAppWindow
    [hint 0x018B] IsWindowEnabled
    [hint 0x0004] AllowSetForegroundWindow
    [hint 0x0195] LoadCursorW

  api-ms-win-core-featurestaging-l1-1-0.dll (4 imports)
    [hint 0x0000] GetFeatureEnabledState
    [hint 0x0004] SubscribeFeatureStateChangeNotification
    [hint 0x0005] UnsubscribeFeatureStateChangeNotification
    [hint 0x0003] RecordFeatureUsage

  SHELL32.dll (9 imports)
    [hint 0x0035] SHAddToRecentDocs
    [hint 0x0097] ShellExecuteW
    [hint 0x004E] SHCreateItemFromParsingName
    [hint 0x000E] DragFinish
    [hint 0x0072] SHGetKnownFolderPath
    [hint 0x000D] DragAcceptFiles
    [hint 0x0010] DragQueryFileW
    [hint 0x0003] CommandLineToArgvW
    [hint 0x0096] ShellExecuteExW

  ole32.dll (14 imports)
    [hint 0x01DE] RevokeDragDrop
    [hint 0x0084] CoUninitialize
    [hint 0x0058] CoInitializeEx
    [hint 0x01DB] RegisterDragDrop
    [hint 0x008B] CoWaitForMultipleHandles
    [hint 0x0164] OleUninitialize
    [hint 0x0151] OleInitialize
    [hint 0x004D] CoGetObjectContext
    [hint 0x003A] CoGetApartmentType
    [hint 0x007E] CoTaskMemAlloc
    [hint 0x0167] PropVariantClear
    [hint 0x0026] CoCreateInstance
    [hint 0x007F] CoTaskMemFree
    [hint 0x0024] CoCreateFreeThreadedMarshaler

  ADVAPI32.dll (15 imports)
    [hint 0x01F2] RegGetValueW
    [hint 0x018A] OpenProcessToken
    [hint 0x006A] CreateProcessAsUserW
    [hint 0x00EF] DuplicateEncryptionInfoFile
    [hint 0x00D9] EventUnregister
    [hint 0x00D7] EventRegister
    [hint 0x00D8] EventSetInformation
    [hint 0x0109] GetTokenInformation
    [hint 0x01CE] RegCloseKey
    [hint 0x01DD] RegDeleteKeyExW
    [hint 0x00B6] DecryptFileW
    [hint 0x01EE] RegEnumValueW
    [hint 0x0204] RegQueryInfoKeyW
    [hint 0x01FD] RegOpenKeyExW
    [hint 0x00DD] EventWriteTransfer

  CRYPT32.dll (2 imports)
    [hint 0x00DF] CryptStringToBinaryW
    [hint 0x007D] CryptBinaryToStringW

  urlmon.dll (1 imports)
    [hint 0x0020] FindMimeFromData

  PROPSYS.dll (2 imports)
    [hint 0x003E] PSGetPropertyDescriptionListFromString
    [hint 0x0096] PropVariantToStringVectorAlloc

  COMDLG32.dll (4 imports)
    [hint 0x0004] CommDlgExtendedError
    [hint 0x000E] PageSetupDlgW
    [hint 0x0008] GetFileTitleW
    [hint 0x0011] PrintDlgExW

  GDI32.dll (28 imports)
    [hint 0x0013] CreateDCW
    [hint 0x0031] EndDoc
    [hint 0x0000] AbortDoc
    [hint 0x0033] EndPage
    [hint 0x0029] CreateSolidBrush
    [hint 0x0081] GetStockObject
    [hint 0x0026] CreateRectRgn
    [hint 0x008F] GetTextMetricsW
    [hint 0x00B3] SetBkMode
    [hint 0x0011] CreateCompatibleDC
    [hint 0x0015] CreateDIBSection
    [hint 0x002C] DeleteDC
    [hint 0x0376] SetAbortProc
    [hint 0x00B0] SelectObject
    [hint 0x001B] CreateFontIndirectW
    [hint 0x0039] EnumFontsW
    [hint 0x0037] EnumFontFamiliesExW
    [hint 0x0097] LPtoDP
    [hint 0x00D9] TextOutW
    [hint 0x00CD] SetWindowExtEx
    [hint 0x00D1] StartDocW
    [hint 0x0089] GetTextExtentPoint32W
    [hint 0x00D2] StartPage
    [hint 0x005D] GetDeviceCaps
    [hint 0x00BF] SetMapMode
    [hint 0x00CB] SetViewportExtEx
    [hint 0x0005] BitBlt
    [hint 0x002F] DeleteObject

  OLEAUT32.dll (8 imports)
    [ord  #    7]
    [ord  #    6]
    [ord  #    8]
    [ord  #    4]
    [ord  #    9]
    [ord  #    2]
    [ord  #  201]
    [ord  #  200]

  COMCTL32.dll (2 imports)
    [ord  #  410]
    [ord  #  413]

  api-ms-win-core-winrt-l1-1-0.dll (1 imports)
    [hint 0x0001] RoGetActivationFactory

  api-ms-win-core-winrt-string-l1-1-0.dll (4 imports)
    [hint 0x0010] WindowsGetStringRawBuffer
    [hint 0x000C] WindowsDeleteString
    [hint 0x000B] WindowsCreateStringReference
    [hint 0x000A] WindowsCreateString

  icu.dll (1 imports)
    [hint 0x0098] u_vformatMessage

  WINSPOOL.DRV (3 imports)
    [hint 0x0096] OpenPrinterW
    [hint 0x008C] GetPrinterDriverW
    [hint 0x001D] ClosePrinter

  dwmapi.dll (4 imports)
    [hint 0x0003] DwmDefWindowProc
    [hint 0x0010] DwmGetWindowAttribute
    [hint 0x001B] DwmSetWindowAttribute
    [hint 0x0008] DwmExtendFrameIntoClientArea

  UxTheme.dll (4 imports)
    [hint 0x004D] OpenThemeData
    [hint 0x0014] DrawThemeTextEx
    [hint 0x0009] CloseThemeData
    [hint 0x003C] GetThemeSysFont

  MSVCP140.dll (98 imports)
    [hint 0x035C] ?exceptions@ios_base@std@@QEAAXH@Z
    [hint 0x01C8] ?_Getcvt@_Locinfo@std@@QEBA?AU_Cvtvec@@XZ
    [hint 0x0083] ??1?$basic_istream@DU?$char_traits@D@std@@@std@@UEAA@XZ
    [hint 0x035F] ?fail@ios_base@std@@QEBA_NXZ
    [hint 0x0275] ?_Throw_Cpp_error@std@@YAXH@Z
    [hint 0x0585] _Mtx_lock
    [hint 0x0589] _Mtx_unlock
    [hint 0x000C] ??0?$basic_ios@DU?$char_traits@D@std@@@std@@IEAA@XZ
    [hint 0x0228] ?_Lock@?$basic_streambuf@DU?$char_traits@D@std@@@std@@UEAAXXZ
    [hint 0x027F] ?_Unlock@?$basic_streambuf@DU?$char_traits@D@std@@@std@@UEAAXXZ
    [hint 0x001A] ??0?$basic_istream@DU?$char_traits@D@std@@@std@@QEAA@PEAV?$basic_streambuf@DU?$char_traits@D@std@@@1@_N@Z
    [hint 0x002F] ??0?$basic_streambuf@DU?$char_traits@D@std@@@std@@IEAA@XZ
    [hint 0x04D5] ?showmanyc@?$basic_streambuf@DU?$char_traits@D@std@@@std@@MEAA_JXZ
    [hint 0x043B] ?pbackfail@?$basic_streambuf@DU?$char_traits@D@std@@@std@@MEAAHH@Z
    [hint 0x0025] ??0?$basic_ostream@DU?$char_traits@D@std@@@std@@QEAA@PEAV?$basic_streambuf@DU?$char_traits@D@std@@@1@_N@Z
    [hint 0x01CB] ?_Getfalse@_Locinfo@std@@QEBAPEBDXZ
    [hint 0x05B5] _Thrd_join
    [hint 0x05B4] _Thrd_id
    [hint 0x028B] ?_Xbad_alloc@std@@YAXXZ
    [hint 0x01E1] ?_Gettrue@_Locinfo@std@@QEBAPEBDXZ
    [hint 0x01F5] ?_Init@?$basic_streambuf@DU?$char_traits@D@std@@@std@@IEAAXXZ
    [hint 0x0527] ?unshift@?$codecvt@DDU_Mbstatet@@@std@@QEBAHAEAU_Mbstatet@@PEAD1AEAPEAD@Z
    [hint 0x0433] ?out@?$codecvt@DDU_Mbstatet@@@std@@QEBAHAEAU_Mbstatet@@PEBD1AEAPEBDPEAD3AEAPEAD@Z
    [hint 0x01B1] ?_Getcat@?$codecvt@DDU_Mbstatet@@@std@@SA_KPEAPEBVfacet@locale@2@PEBV42@@Z
    [hint 0x03C9] ?id@?$codecvt@DDU_Mbstatet@@@std@@2V0locale@2@A
    [hint 0x029D] ?always_noconv@codecvt_base@std@@QEBA_NXZ
    [hint 0x0520] ?underflow@?$basic_streambuf@DU?$char_traits@D@std@@@std@@MEAAHXZ
    [hint 0x03FA] ?in@?$codecvt@DDU_Mbstatet@@@std@@QEBAHAEAU_Mbstatet@@PEBD1AEAPEBDPEAD3AEAPEAD@Z
    [hint 0x051B] ?uflow@?$basic_streambuf@DU?$char_traits@D@std@@@std@@MEAAHXZ
    [hint 0x0080] ??1?$basic_iostream@DU?$char_traits@D@std@@@std@@UEAA@XZ
    [hint 0x054D] _Cnd_destroy_in_situ
    [hint 0x0503] ?tellg@?$basic_istream@DU?$char_traits@D@std@@@std@@QEAA?AV?$fpos@U_Mbstatet@@@2@XZ
    [hint 0x054E] _Cnd_do_broadcast_at_thread_exit
    [hint 0x0550] _Cnd_init_in_situ
    [hint 0x0555] _Cnd_wait
    [hint 0x0552] _Cnd_signal
    [hint 0x057D] _Mbrtowc
    [hint 0x01B8] ?_Getcat@?$ctype@_W@std@@SA_KPEAPEBVfacet@locale@2@PEBV42@@Z
    [hint 0x0413] ?is@?$ctype@_W@std@@QEBA_NF_W@Z
    [hint 0x03D1] ?id@?$ctype@_W@std@@2V0locale@2@A
    [hint 0x03CE] ?id@?$collate@_W@std@@2V0locale@2@A
    [hint 0x006D] ??0_Lockit@std@@QEAA@H@Z
    [hint 0x006C] ??0_Locinfo@std@@QEAA@PEBD@Z
    [hint 0x0543] ?xsgetn@?$basic_streambuf@DU?$char_traits@D@std@@@std@@MEAA_JPEAD_J@Z
    [hint 0x05C9] _Wcsxfrm
    [hint 0x05C8] _Wcscoll
    [hint 0x0438] ?overflow@?$basic_streambuf@DU?$char_traits@D@std@@@std@@MEAAHH@Z
    [hint 0x0546] ?xsputn@?$basic_streambuf@DU?$char_traits@D@std@@@std@@MEAA_JPEBD_J@Z
    [hint 0x00A5] ??1_Lockit@std@@QEAA@XZ
    [hint 0x01C6] ?_Getcoll@_Locinfo@std@@QEBA?AU_Collvec@@XZ
    [hint 0x04B5] ?setbuf@?$basic_streambuf@DU?$char_traits@D@std@@@std@@MEAAPEAV12@PEAD_J@Z
    [hint 0x0291] ?_Xregex_error@std@@YAXW4error_type@regex_constants@1@@Z
    [hint 0x04FD] ?sync@?$basic_streambuf@DU?$char_traits@D@std@@@std@@MEAAHXZ
    [hint 0x03F6] ?imbue@?$basic_streambuf@DU?$char_traits@D@std@@@std@@MEAAXAEBVlocale@2@@Z
    [hint 0x00A4] ??1_Locinfo@std@@QEAA@XZ
    [hint 0x01F2] ?_Incref@facet@locale@std@@UEAAXXZ
    [hint 0x0089] ??1?$basic_streambuf@DU?$char_traits@D@std@@@std@@UEAA@XZ
    [hint 0x0514] ?tolower@?$ctype@_W@std@@QEBA_W_W@Z
    [hint 0x0513] ?tolower@?$ctype@_W@std@@QEBAPEB_WPEA_WPEB_W@Z
    [hint 0x049E] ?seekg@?$basic_istream@DU?$char_traits@D@std@@@std@@QEAAAEAV12@V?$fpos@U_Mbstatet@@@2@@Z
    [hint 0x04ED] ?swap@?$basic_iostream@DU?$char_traits@D@std@@@std@@IEAAXAEAV12@@Z
    [hint 0x0013] ??0?$basic_iostream@DU?$char_traits@D@std@@@std@@QEAA@PEAV?$basic_streambuf@DU?$char_traits@D@std@@@1@@Z
    [hint 0x04C5] ?setstate@?$basic_ios@DU?$char_traits@D@std@@@std@@QEAAXH_N@Z
    [hint 0x0368] ?flush@?$basic_ostream@DU?$char_traits@D@std@@@std@@QEAAAEAV12@XZ
    [hint 0x028F] ?_Xout_of_range@std@@YAXPEBD@Z
    [hint 0x007D] ??1?$basic_ios@DU?$char_traits@D@std@@@std@@UEAA@XZ
    [hint 0x0506] ?tellp@?$basic_ostream@DU?$char_traits@D@std@@@std@@QEAA?AV?$fpos@U_Mbstatet@@@2@XZ
    [hint 0x01AD] ?_Fiopen@std@@YAPEAU_iobuf@@PEB_WHH@Z
    [hint 0x028C] ?_Xbad_function_call@std@@YAXXZ
    [hint 0x0296] ?__ExceptionPtrCopyException@@YAXPEAXPEBX1@Z
    [hint 0x03C0] ?getloc@?$basic_streambuf@DU?$char_traits@D@std@@@std@@QEBA?AVlocale@2@XZ
    [hint 0x051F] ?uncaught_exceptions@std@@YAHXZ
    [hint 0x0591] _Query_perf_frequency
    [hint 0x0590] _Query_perf_counter
    [hint 0x029A] ?__ExceptionPtrRethrow@@YAXPEBX@Z
    [hint 0x0298] ?__ExceptionPtrCurrentException@@YAXPEAX@Z
    [hint 0x0086] ??1?$basic_ostream@DU?$char_traits@D@std@@@std@@UEAA@XZ
    [hint 0x0295] ?__ExceptionPtrCopy@@YAXPEAXPEBX@Z
    [hint 0x0293] ?__ExceptionPtrAssign@@YAXPEAXPEBX@Z
    [hint 0x05B8] _Thrd_yield
    [hint 0x0285] ?_Winerror_map@std@@YAHH@Z
    [hint 0x0273] ?_Syserror_map@std@@YAPEBDH@Z
    [hint 0x028E] ?_Xlength_error@std@@YAXPEBD@Z
    [hint 0x019E] ?_Decref@facet@locale@std@@UEAAPEAV_Facet_base@3@XZ
    [hint 0x00AB] ??1facet@locale@std@@MEAA@XZ
    [hint 0x0075] ??0facet@locale@std@@IEAA@_K@Z
    [hint 0x02A6] ?clear@?$basic_ios@DU?$char_traits@D@std@@@std@@QEAAXH_N@Z
    [hint 0x04A7] ?seekp@?$basic_ostream@DU?$char_traits@D@std@@@std@@QEAAAEAV12@V?$fpos@U_Mbstatet@@@2@@Z
    [hint 0x01D5] ?_Getgloballocale@locale@std@@CAPEAV_Locimp@12@XZ
    [hint 0x03E9] ?id@?$numpunct@_W@std@@2V0locale@2@A
    [hint 0x0299] ?__ExceptionPtrDestroy@@YAXPEAX@Z
    [hint 0x0297] ?__ExceptionPtrCreate@@YAXPEAX@Z
    [hint 0x0131] ??Bid@locale@std@@QEAA_KXZ
    [hint 0x03E7] ?id@?$numpunct@D@std@@2V0locale@2@A
    [hint 0x020F] ?_Init@locale@std@@CAPEAV_Locimp@12@_N@Z
    [hint 0x048D] ?read@?$basic_istream@DU?$char_traits@D@std@@@std@@QEAAAEAV12@PEAD_J@Z
    [hint 0x053F] ?write@?$basic_ostream@DU?$char_traits@D@std@@@std@@QEAAAEAV12@PEBD_J@Z
    [hint 0x01DC] ?_Getlconv@_Locinfo@std@@QEBAPEBUlconv@@XZ

  MSVCP140_ATOMIC_WAIT.dll (3 imports)
    [hint 0x0009] __std_atomic_wait_direct
    [hint 0x0006] __std_atomic_notify_one_direct
    [hint 0x0004] __std_atomic_notify_all_direct

  VCRUNTIME140_1.dll (1 imports)
    [hint 0x0000] __CxxFrameHandler4

  VCRUNTIME140.dll (14 imports)
    [hint 0x001B] __current_exception
    [hint 0x003C] memcpy
    [hint 0x0040] strchr
    [hint 0x0044] wcschr
    [hint 0x0036] _purecall
    [hint 0x003B] memcmp
    [hint 0x0022] __std_exception_destroy
    [hint 0x0021] __std_exception_copy
    [hint 0x0023] __std_terminate
    [hint 0x003E] memset
    [hint 0x003D] memmove
    [hint 0x0001] _CxxThrowException
    [hint 0x001C] __current_exception_context
    [hint 0x0008] __C_specific_handler

  api-ms-win-crt-runtime-l1-1-0.dll (21 imports)
    [hint 0x0038] _invalid_parameter_noinfo
    [hint 0x0021] _errno
    [hint 0x0042] _set_app_type
    [hint 0x0054] abort
    [hint 0x002B] _get_narrow_winmain_command_line
    [hint 0x003D] _register_thread_local_exe_atexit_callback
    [hint 0x0015] _c_exit
    [hint 0x0016] _cexit
    [hint 0x0039] _invalid_parameter_noinfo_noreturn
    [hint 0x0067] terminate
    [hint 0x001E] _crt_atexit
    [hint 0x003C] _register_onexit_function
    [hint 0x0034] _initialize_onexit_table
    [hint 0x0023] _exit
    [hint 0x0055] exit
    [hint 0x0037] _initterm_e
    [hint 0x0033] _initialize_narrow_environment
    [hint 0x0018] _configure_narrow_argv
    [hint 0x0040] _seh_filter_exe
    [hint 0x0014] _beginthreadex
    [hint 0x0036] _initterm

  api-ms-win-crt-string-l1-1-0.dll (6 imports)
    [hint 0x00A8] wcsncpy_s
    [hint 0x007B] iswspace
    [hint 0x00A1] wcscpy_s
    [hint 0x0076] iswdigit
    [hint 0x00A9] wcsnlen
    [hint 0x004A] _wcsicmp

  api-ms-win-crt-stdio-l1-1-0.dll (17 imports)
    [hint 0x007F] fputc
    [hint 0x008A] fwrite
    [hint 0x0074] fclose
    [hint 0x0039] _get_stream_buffer_pointers
    [hint 0x0098] setvbuf
    [hint 0x0054] _set_fmode
    [hint 0x0001] __p__commode
    [hint 0x0079] fgetpos
    [hint 0x002F] _fseeki64
    [hint 0x0083] fread
    [hint 0x000D] __stdio_common_vsprintf
    [hint 0x0088] fsetpos
    [hint 0x0077] fflush
    [hint 0x009D] ungetc
    [hint 0x0011] __stdio_common_vswprintf
    [hint 0x0078] fgetc
    [hint 0x000B] __stdio_common_vsnprintf_s

  api-ms-win-crt-heap-l1-1-0.dll (6 imports)
    [hint 0x001A] realloc
    [hint 0x0008] _callnewh
    [hint 0x0019] malloc
    [hint 0x0017] calloc
    [hint 0x0018] free
    [hint 0x0016] _set_new_mode

  api-ms-win-crt-math-l1-1-0.dll (5 imports)
    [hint 0x0017] _dsign
    [hint 0x0025] _fdsign
    [hint 0x003C] _ldsign
    [hint 0x007D] ceilf
    [hint 0x0009] __setusermatherr

  api-ms-win-crt-locale-l1-1-0.dll (3 imports)
    [hint 0x0000] ___lc_codepage_func
    [hint 0x0012] localeconv
    [hint 0x0008] _configthreadlocale

  api-ms-win-crt-convert-l1-1-0.dll (4 imports)
    [hint 0x006E] wcstol
    [hint 0x005E] strtod
    [hint 0x0065] strtoull
    [hint 0x0063] strtoll

  api-ms-win-crt-filesystem-l1-1-0.dll (2 imports)
    [hint 0x0024] _unlock_file
    [hint 0x0016] _lock_file

=== DEBUG DIRECTORY ===
  [0] Type: 2 (CodeView) | Size: 0x3B | RVA: 0x00135754 | Raw: 0x00134354
      Timestamp: 0x66DB9A0F (07.09.2024 00:10:55 UTC)
      PDB : D:\a\_work\1\b\Notepad\Notepad.pdb
      GUID: 81B65C25-743C-4586-8D8D-5AD680642D8E (Age: 1)
  [1] Type: 13 (POGO) | Size: 0x470 | RVA: 0x00135790 | Raw: 0x00134390
      Timestamp: 0x66DB9A0F (07.09.2024 00:10:55 UTC)
  [2] Type: 14 (ILTCG) | Size: 0x0 | RVA: 0x00000000 | Raw: 0x00000000
      Timestamp: 0x66DB9A0F (07.09.2024 00:10:55 UTC)

=== TLS DIRECTORY ===
  RawData Start / End : 0x140135C20 / 0x140136728
  AddressOfIndex      : 0x14016F184
  AddressOfCallBacks  : 0x1400D9388
  SizeOfZeroFill      : 0x0 | Characteristics: 0x500000
  Callbacks (2):
    [0] 0x1400C53F0
    [1] 0x1400C5460

=== LOAD CONFIG ===
  Size            : 0x140 (320 bytes)
  SecurityCookie  : 0x140151040
  GuardCF Check   : 0x1400D9158 | GuardFlags: 0x00017500

=== BASE RELOCATIONS ===
  Blocks: 52 | Total fixups: 2452
  [  0] Page RVA: 0x000D9000  (64 entries)
  [  1] Page RVA: 0x000F7000  (15 entries)
  [  2] Page RVA: 0x000FA000  (182 entries)
  [  3] Page RVA: 0x00100000  (17 entries)
  [  4] Page RVA: 0x00101000  (134 entries)
  [  5] Page RVA: 0x00102000  (11 entries)
  [  6] Page RVA: 0x00103000  (81 entries)
  [  7] Page RVA: 0x00104000  (17 entries)
  [  8] Page RVA: 0x00106000  (9 entries)
  [  9] Page RVA: 0x00107000  (80 entries)
  [ 10] Page RVA: 0x00109000  (147 entries)
  [ 11] Page RVA: 0x0010A000  (23 entries)
  [ 12] Page RVA: 0x00113000  (80 entries)
  [ 13] Page RVA: 0x00114000  (422 entries)
  [ 14] Page RVA: 0x00118000  (6 entries)
  [ 15] Page RVA: 0x00119000  (2 entries)
  [ 16] Page RVA: 0x0011A000  (157 entries)
  [ 17] Page RVA: 0x0011B000  (98 entries)
  [ 18] Page RVA: 0x0011D000  (14 entries)
  [ 19] Page RVA: 0x0011E000  (111 entries)
  [ 20] Page RVA: 0x0011F000  (144 entries)
  [ 21] Page RVA: 0x00120000  (15 entries)
  [ 22] Page RVA: 0x00151000  (43 entries)
  [ 23] Page RVA: 0x00152000  (30 entries)
  [ 24] Page RVA: 0x00153000  (15 entries)
  [ 25] Page RVA: 0x00154000  (15 entries)
  [ 26] Page RVA: 0x00155000  (28 entries)
  [ 27] Page RVA: 0x00156000  (14 entries)
  [ 28] Page RVA: 0x00157000  (35 entries)
  [ 29] Page RVA: 0x00158000  (24 entries)
  [ 30] Page RVA: 0x00159000  (22 entries)
  [ 31] Page RVA: 0x0015A000  (23 entries)
  [ 32] Page RVA: 0x0015B000  (23 entries)
  [ 33] Page RVA: 0x0015C000  (23 entries)
  [ 34] Page RVA: 0x0015D000  (24 entries)
  [ 35] Page RVA: 0x0015E000  (23 entries)
  [ 36] Page RVA: 0x0015F000  (20 entries)
  [ 37] Page RVA: 0x00160000  (20 entries)
  [ 38] Page RVA: 0x00161000  (13 entries)
  [ 39] Page RVA: 0x00162000  (15 entries)
  [ 40] Page RVA: 0x00163000  (15 entries)
  [ 41] Page RVA: 0x00164000  (11 entries)
  [ 42] Page RVA: 0x00165000  (12 entries)
  [ 43] Page RVA: 0x00166000  (13 entries)
  [ 44] Page RVA: 0x00167000  (11 entries)
  [ 45] Page RVA: 0x00168000  (12 entries)
  [ 46] Page RVA: 0x00169000  (18 entries)
  [ 47] Page RVA: 0x0016A000  (17 entries)
  [ 48] Page RVA: 0x0016B000  (41 entries)
  [ 49] Page RVA: 0x0016C000  (16 entries)
  [ 50] Page RVA: 0x0016D000  (16 entries)
  [ 51] Page RVA: 0x0016E000  (31 entries)

=== RESOURCES ===
  Total entries: 17 across 8 type(s)
  VS_FIXEDFILEINFO: File=11.2407.9.0 | Product=11.2407.9.0

  Type                   Items    Total Size
  ---------------------- -------- ----------------
  "EDPENLIGHTENEDAPPINFOID" 1        2 bytes
  "EDPPERMISSIVEAPPINFOID" 1        2 bytes
  RT_ICON (3)            7        50830 bytes (49.64 KB)
  RT_DIALOG (5)          4        1472 bytes (1.44 KB)
  RT_RCDATA (10)         1        3025 bytes (2.95 KB)
  RT_GROUP_ICON (14)     1        104 bytes
  RT_VERSION (16)        1        764 bytes
  RT_MANIFEST (24)       1        1207 bytes (1.18 KB)

=== SECURITY / SIGNATURE ===
  Raw Offset: 0x00186A00 | Total Size: 10288 bytes | Certs: 1
  [0] Offset: 0x00186A00 | Len: 10288 bytes | Rev: 0x0200 | Type: 2 (PKCS#7 SignedData)
```
</details>
