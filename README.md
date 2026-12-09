## Overview

An educational Windows security research project based on the original C++ implementation by Hacker House.

The primary goal was to port the original implementation from C++ to C and adapt it to the Beacon Object File (BOF) format.

## Implementation Changes

- Ported the original C++ implementation to C.
- Replaced C++ abstractions with native C implementations.
- Implemented custom memory and Unicode string manipulation functions.
- Adapted Windows API declarations for Dynamic Function Resolution (DFR).
- Reworked PE resource handling.
- Modified the original DLL implementation (UI iscsicpl.exe is not displayed).
- Added partial resource cleanup and memory management.
- changed isciexe.h (UI iscsicpl.exe is not displayed)

## Development Environment

- **Language:** C / C++
- **Architecture:** x64
- **IDE:** Visual Studio 2022
- **Compiler:** MSVC
- **Object format:** COFF

## Build

The project was compiled using the Microsoft Visual C++ compiler (MSVC) for the x64 architecture.

The resulting object file uses the COFF format.

## Testing

The implementation was tested locally using COFFLoader on an x64 Windows system.
<img width="1571" height="828" alt="изображение" src="https://github.com/user-attachments/assets/8585aecc-63d2-4d88-a4e7-71a5c4a12c48" />


## Project Status

Educational prototype developed as part of my Red Team studies.

Resource management and error handling remain areas for further improvement.

## Credits

- [Hacker House — Original C++ implementation](https://github.com/hackerhouse-opensource/iscsicpl_bypassUAC)
- [Cobalt Strike — BOF template](https://github.com/Cobalt-Strike/bof_template)

C port and implementation modifications by **Diamorphine**.

## Disclaimer

This project is intended for educational purposes and authorized security research only.
