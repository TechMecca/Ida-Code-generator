# 🧠 IDA Code Generator (Function Wrapper & Detour Plugin)

A plugin for **IDA Pro 9.1** that automatically generates ready-to-use C/C++ code for interacting with analyzed functions.
It supports both **direct function calling wrappers** and **detouring/hooking stubs**, making it easier to integrate reverse-engineered code into real projects.

---

## 🚀 Features

* 🔌 Native **IDA Pro 9.1 plugin integration**
* 🧩 Generates **C/C++ callable wrappers** for identified functions
* 🪝 Generates **detour / hook templates** for function interception
* ⚙️ Automates repetitive reverse engineering boilerplate
* 📄 Converts IDA-analyzed functions into reusable project code
* 🧠 Works directly from disassembled function context
* 💡 Speeds up binary integration and runtime patching workflows

---

## 🎯 What This Plugin Does

When analyzing a binary in IDA, this plugin can:

### 1. Generate Function Call Wrappers

It produces clean code that allows you to call reverse-engineered functions directly from your own project:

```cpp
int __stdcall sub_401000(int a1, int a2)
{
    return ((int(__stdcall*)(int, int))0x401000)(a1, a2);
}
```

---

### 2. Generate Detour / Hook Stubs

It can also generate hook templates for redirecting execution flow:

```cpp
typedef int(__stdcall* t_sub_401000)(int a1, int a2);
t_sub_401000 o_sub_401000;

int __stdcall hk_sub_401000(int a1, int a2)
{
    // custom logic here
    return o_sub_401000(a1, a2);
}
```

---

## 📦 Requirements

* IDA Pro **9.1**
* IDAPython enabled
* C/C++ compiler (for integrating generated output)
* Optional: hooking library (MinHook, Detours, etc.)

---

## 📁 Installation

1. Open your IDA installation directory:

```
<IDA_INSTALLATION>/plugins/
```

2. Copy:

```
ida_Code_generator.py
```

3. Restart IDA Pro

4. The plugin will appear under:

```
Edit → Plugins → Code Generator
```

---

## ▶️ Usage

1. Load a binary in IDA Pro
2. Wait for auto-analysis to complete
3. Select a function or location
4. Run the plugin:

```
Edit → Plugins → Code Generator
```

5. Choose output type:

* Function Call Wrapper
* Hook / Detour Stub
* Full function export list (if supported)

6. Copy generated code into your project

---

## 🧠 How It Works

The plugin leverages **IDAPython APIs** to:

* Identify selected or discovered functions
* Extract function signatures (where possible)
* Read addresses, calling conventions, and arguments
* Generate structured C/C++ code templates
* Output ready-to-use integration snippets

It bridges the gap between:

> 🔍 Reverse engineering (IDA analysis)
> and
> 🧱 Real-world code integration

---

## 📂 File Structure

```
ida_Code_generator.py   # Main IDA Pro 9.1 plugin
```

---

## 💡 Use Cases

* Reverse engineering software for research or auditing
* Game hacking / modding workflows (where permitted)
* Malware analysis and behavioral redirection
* Binary API reconstruction
* Rapid prototyping of function interfaces
* Hooking and detouring runtime behavior

---

## ⚠️ Disclaimer

This tool is intended strictly for **educational, research, and authorized security testing purposes only**.

Do not use this plugin on software you do not own or have explicit permission to analyze.

The author is not responsible for misuse.

---

## 🤝 Contributing

Pull requests are welcome.

Ideas for improvement:

* Better type inference from IDA signatures
* Improved calling convention detection
* Support for additional hook frameworks
* Export formats (JSON, LLVM IR, etc.)

---

## 📜 License

The MIT License (MIT)

Copyright (c) 2011-2026 The Bootstrap Authors

Permission is hereby granted, free of charge, to any person obtaining a copy
of this software and associated documentation files (the "Software"), to deal
in the Software without restriction, including without limitation the rights
to use, copy, modify, merge, publish, distribute, sublicense, and/or sell
copies of the Software, and to permit persons to whom the Software is
furnished to do so, subject to the following conditions:

The above copyright notice and this permission notice shall be included in
all copies or substantial portions of the Software.

THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND, EXPRESS OR
IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF MERCHANTABILITY,
FITNESS FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT. IN NO EVENT SHALL THE
AUTHORS OR COPYRIGHT HOLDERS BE LIABLE FOR ANY CLAIM, DAMAGES OR OTHER
LIABILITY, WHETHER IN AN ACTION OF CONTRACT, TORT OR OTHERWISE, ARISING FROM,
OUT OF OR IN CONNECTION WITH THE SOFTWARE OR THE USE OR OTHER DEALINGS IN
THE SOFTWARE.

---

## 🔗 Notes

This plugin is designed for **IDA Pro 9.1**, but may be adaptable to other versions with minor API adjustments.
