"""
IDA 9.1 Code Generator Plugin - Simplified Version
Automatically generates code for hooking and calling functions
with proper calling convention handling (__thiscall, __cdecl, __stdcall, etc.)

Features:
- Generate Detours hook code
- Generate function pointers to call functions at specific addresses
- Intelligent parameter name handling
- Proper type extraction and cleanup

Compatible with IDA 9.1+
"""

import idaapi
import idautils
import idc
import re
from PyQt5 import QtWidgets, QtGui

# Plugin metadata
__author__ = "Tech Mecca"
__version__ = "2.0.0"


class DetoursFunctionAnalyzer:
    """Analyzes functions and generates Detours hook code"""
    
    def __init__(self):
        pass
    
    def get_calling_convention(self, ea):
        """Determine calling convention for function at ea"""
        try:
            func = idaapi.get_func(ea)
            if not func:
                return "__cdecl"
            
            tif = idaapi.tinfo_t()
            if idaapi.get_tinfo(tif, ea):
                cc = tif.get_cc()
                
                if cc == idaapi.CM_CC_THISCALL or cc == 5:
                    return "__thiscall"
                elif cc == idaapi.CM_CC_STDCALL or cc == 2:
                    return "__stdcall"
                elif cc == idaapi.CM_CC_FASTCALL or cc == 4:
                    return "__fastcall"
                elif cc == idaapi.CM_CC_CDECL or cc == 0:
                    return "__cdecl"
            
            return "__cdecl"
        except:
            return "__cdecl"
    
    def get_function_signature(self, ea):
        """Generate function signature for Detours"""
        try:
            func_name = idc.get_func_name(ea)
            if not func_name:
                func_name = f"unknown_{ea:X}"
            
            idaapi.msg(f"[CodeGen] Analyzing function: {func_name} @ 0x{ea:X}\n")
            
            tif = idaapi.tinfo_t()
            if idaapi.get_tinfo(tif, ea):
                sig_str = tif.dstr()
                if sig_str:
                    sig_str = self.add_parameter_names(sig_str)
                    
                    # Insert function name if not present
                    if "(" in sig_str and func_name not in sig_str:
                        paren_pos = sig_str.find("(")
                        sig_str = sig_str[:paren_pos].rstrip() + " " + func_name + sig_str[paren_pos:]
                    
                    idaapi.msg(f"[CodeGen] Signature: {sig_str}\n")
                    return {
                        "name": func_name,
                        "signature": sig_str,
                        "full_sig": sig_str
                    }
            
            return {
                "name": func_name,
                "signature": f"DWORD __cdecl {func_name}(void)",
                "full_sig": f"DWORD __cdecl {func_name}(void)"
            }
        except Exception as e:
            idaapi.msg(f"[CodeGen] Error analyzing function: {e}\n")
            return None
    
    def add_parameter_names(self, signature):
        """Add parameter names if they're missing from signature"""
        paren_start = signature.rfind('(')
        paren_end = signature.rfind(')')
        
        if paren_start < 0 or paren_end < 0:
            return signature
        
        before_params = signature[:paren_start+1]
        params_str = signature[paren_start+1:paren_end]
        after_params = signature[paren_end:]
        
        if not params_str.strip() or params_str.strip() == "void":
            return signature
        
        params = [p.strip() for p in params_str.split(',')]
        new_params = []
        
        type_keywords = {
            'int', 'char', 'float', 'double', 'void', 'long', 'short',
            'unsigned', 'signed', 'const', 'volatile', 'static',
            'struct', 'class', 'enum', 'bool', 'wchar_t', 'size_t'
        }
        
        for i, param in enumerate(params):
            if not param:
                continue
            
            param = self._clean_type_names(param)
            words = param.split()
            
            if not words:
                continue
            
            last_word = words[-1]
            
            prefix = ''
            name = last_word
            while name and name[0] in '*&':
                prefix += name[0]
                name = name[1:]
            
            is_type_only = (
                last_word in type_keywords or
                last_word.endswith('*') or
                last_word.endswith('&') or
                (last_word.startswith('*') and len(words) == 1) or
                (last_word.startswith('&') and len(words) == 1)
            )
            
            if not is_type_only:
                if "this" in name:
                    name = name.replace("this", "_this")
                    words[-1] = prefix + name
                    new_params.append(" ".join(words))
                else:
                    new_params.append(param)
            else:
                new_params.append(f"{param} arg{i}")
        
        if new_params:
            new_params_str = ", ".join(new_params)
            return before_params + new_params_str + after_params
        
        return signature
    
    def _clean_type_names(self, param_str):
        """Remove leading underscore from IDA types like _DWORD, _BYTE, etc."""
        ida_types = ['_DWORD', '_BYTE', '_WORD', '_QWORD', '_CHAR', '_LONG', '_SHORT', '_INT', '_FLOAT', '_DOUBLE']
        clean_types = ['DWORD', 'BYTE', 'WORD', 'QWORD', 'CHAR', 'LONG', 'SHORT', 'INT', 'FLOAT', 'DOUBLE']
        
        for ida_type, clean_type in zip(ida_types, clean_types):
            param_str = param_str.replace(ida_type, clean_type)
        
        param_str = param_str.replace(' *', '*').replace('* ', '*')
        param_str = param_str.replace(' &', '&').replace('& ', '&')
        param_str = param_str.replace('const*', 'const *').replace('const&', 'const &')
        
        return param_str
    
    def _parse_and_clean_params(self, signature):
        """Parse parameters and return cleaned (type, name) pairs"""
        paren_start = signature.rfind('(')
        paren_end = signature.rfind(')')
        
        if paren_start < 0 or paren_end < 0:
            return []
        
        params_str = signature[paren_start+1:paren_end]
        
        if not params_str.strip() or params_str.strip() == "void":
            return []
        
        params = [p.strip() for p in params_str.split(',')]
        result = []
        
        for i, param in enumerate(params):
            if not param or param == "...":
                # Skip empty parameters and variadic parameters
                continue
            
            if '//' in param:
                param = param.split('//')[0].strip()
            
            param = self._clean_type_names(param)
            
            # Handle compact parameters like "CDataStore*pData"
            match = re.match(r'^(.+?)(\*+|&+)?([a-zA-Z_][a-zA-Z0-9_]*)$', param.strip())
            
            if match:
                type_part = match.group(1).strip()
                pointer_part = match.group(2) or ""
                param_name = match.group(3)
                param_type = type_part + pointer_part
                param_type = param_type.replace(" * ", "*").replace(" *", "*")
                param_type = param_type.replace(" & ", "&").replace(" &", "&")
            else:
                words = param.split()
                if not words:
                    continue
                
                param_name = words[-1]
                type_words = words[:-1]
                param_type = " ".join(type_words).strip()
            
            # Clean parameter name: "this" → "_this"
            if param_name == 'this':
                param_name = '_this'
            elif param_name != '_this' and 'this' in param_name:
                param_name = param_name.replace('this', '_this')
            
            if param_type:
                full_param = f"{param_type} {param_name}"
            else:
                full_param = param_name
            
            result.append({
                "full": full_param,
                "type": param_type,
                "name": param_name
            })
        
        return result
    
    def _extract_return_type(self, signature):
        """Extract return type from signature"""
        paren_idx = signature.rfind('(')
        if paren_idx <= 0:
            return "DWORD"
        
        before_paren = signature[:paren_idx].strip()
        
        cc_keywords = ['__cdecl', '__stdcall', '__fastcall', '__thiscall']
        cc = "__cdecl"
        cc_idx = -1
        
        for keyword in cc_keywords:
            idx = before_paren.rfind(keyword)
            if idx >= 0 and idx > cc_idx:
                cc = keyword
                cc_idx = idx
        
        if cc_idx >= 0:
            # Calling convention found - return type is before it
            ret_type = before_paren[:cc_idx].strip()
        else:
            # No calling convention - need to remove function name from the end
            # The function name is the last word/identifier before the paren
            # Everything else is the return type
            
            # Split by spaces to find the last word (function name)
            words = before_paren.split()
            if len(words) > 1:
                # Multiple words - last one is function name, rest is return type
                ret_type = " ".join(words[:-1])
            else:
                # Single word - it's the return type
                ret_type = before_paren
        
        if not ret_type:
            ret_type = "DWORD"
        
        ret_type = self._clean_type_names(ret_type)
        ret_type = ret_type.replace(" *", "*")
        
        return ret_type
    
    def _extract_calling_convention(self, signature):
        """Extract calling convention from signature"""
        cc_keywords = ['__cdecl', '__stdcall', '__fastcall', '__thiscall']
        for keyword in cc_keywords:
            if keyword in signature:
                return keyword
        return "__cdecl"
    
    def _extract_param_names(self, signature):
        """Extract parameter names from signature"""
        paren_start = signature.rfind('(')
        paren_end = signature.rfind(')')
        
        if paren_start < 0 or paren_end < 0:
            return []
        
        params_str = signature[paren_start+1:paren_end]
        
        if not params_str.strip() or params_str.strip() == "void":
            return []
        
        params = [p.strip() for p in params_str.split(',')]
        param_names = []
        
        for param in params:
            if not param:
                continue
            
            if '//' in param:
                param = param.split('//')[0].strip()
            
            param = self._clean_type_names(param)
            words = param.split()
            if words:
                param_name = words[-1]
                if param_name == "this":
                    param_name = "_this"
                elif "this" in param_name:
                    param_name = param_name.replace("this", "_this")
                param_names.append(param_name)
        
        return param_names
    
    def generate_detours_hook(self, ea):
        """Generate complete Detours hook code"""
        try:
            idaapi.msg(f"[CodeGen] Generating hook for 0x{ea:X}\n")
            sig = self.get_function_signature(ea)
            
            if not sig or not sig.get('signature'):
                return None
            
            func_name = sig["name"]
            original_sig = sig["signature"]
            safe_func_name = func_name.replace("::", "_")
            
            is_thiscall = "__thiscall" in original_sig
            ret_type = self._extract_return_type(original_sig)
            
            lines = []
            lines.append(f"// Original function: {func_name} @ 0x{ea:X}")
            
            # Apply consistent pointer spacing to signature comment
            formatted_sig = re.sub(r'\*([a-zA-Z_])', r'* \1', original_sig)
            lines.append(f"// Signature from IDA: {formatted_sig}")
            
            paren_idx = original_sig.rfind('(')
            if paren_idx > 0:
                before_paren = original_sig[:paren_idx].strip()
                
                cc_keywords = ['__cdecl', '__stdcall', '__fastcall', '__thiscall']
                cc = "__cdecl"
                cc_idx = -1
                
                for keyword in cc_keywords:
                    if keyword in before_paren:
                        cc = keyword
                        cc_idx = before_paren.rfind(keyword)
                        break
                
                if cc_idx >= 0:
                    ret_type_for_typedef = before_paren[:cc_idx].strip()
                else:
                    ret_type_for_typedef = before_paren.strip()
                
                ret_type_for_typedef = self._clean_type_names(ret_type_for_typedef)
                parsed_params = self._parse_and_clean_params(original_sig)
                
                if parsed_params:
                    param_list = [p["full"] for p in parsed_params]
                    params_str = ", ".join(param_list)
                else:
                    params_str = "void"
                
                lines.append(f"typedef {ret_type_for_typedef} ({cc}* Original{safe_func_name}Fn_t)({params_str});")
            
            lines.append(f"Original{safe_func_name}Fn_t Original{safe_func_name} = NULL;")
            lines.append("")
            
            hooked_func_name = f"{safe_func_name}Hk"
            
            if is_thiscall:
                parsed_params = self._parse_and_clean_params(original_sig)
                
                if parsed_params:
                    first_param_type = parsed_params[0]["type"]
                    other_params = parsed_params[1:]
                    
                    hooked_params = [f"{first_param_type} _this", "int edx"]
                    hooked_params.extend([p["full"] for p in other_params])
                    hooked_param_str = ", ".join(hooked_params)
                else:
                    hooked_param_str = f"void* _this, int edx"
                
                lines.append(f"{ret_type} __fastcall {hooked_func_name}({hooked_param_str})")
                lines.append("{")
                lines.append(f"    // TODO: Add hook logic here")
                lines.append(f"    ")
                
                call_params = "_this"
                for p in other_params:
                    call_params += f", {p['name']}"
                
                if ret_type.strip() in ("void", "VOID"):
                    lines.append(f"    Original{safe_func_name}({call_params});")
                else:
                    lines.append(f"    return Original{safe_func_name}({call_params});")
            else:
                parsed_params = self._parse_and_clean_params(original_sig)
                
                if parsed_params:
                    hooked_params = [p["full"] for p in parsed_params]
                    hooked_param_str = ", ".join(hooked_params)
                else:
                    hooked_param_str = "void"
                
                cc = self._extract_calling_convention(original_sig)
                lines.append(f"{ret_type} {cc} {hooked_func_name}({hooked_param_str})")
                lines.append("{")
                lines.append(f"    // TODO: Add hook logic here")
                lines.append(f"    ")
                
                if parsed_params:
                    call_params = ", ".join([p["name"] for p in parsed_params])
                else:
                    call_params = ""
                
                if ret_type.strip() in ("void", "VOID"):
                    lines.append(f"    Original{safe_func_name}({call_params});")
                else:
                    lines.append(f"    return Original{safe_func_name}({call_params});")
            
            lines.append("}")
            lines.append("")
            lines.append(f"DetourTransactionBegin();")
            lines.append(f"DetourUpdateThread(GetCurrentThread());")
            lines.append(f"DetourAttach((PVOID*)&Original{safe_func_name}, (PVOID){hooked_func_name});")
            lines.append(f"DetourTransactionCommit();")
            
            return "\n".join(lines)
            
        except Exception as e:
            idaapi.msg(f"[CodeGen] Exception: {e}\n")
            return None
    
    def generate_calling_function(self, ea):
        """Generate a calling function that invokes the original at the given address"""
        try:
            idaapi.msg(f"[CodeGen] Generating calling function for 0x{ea:X}\n")
            sig = self.get_function_signature(ea)
            
            if not sig or not sig.get('signature'):
                return None
            
            func_name = sig["name"]
            original_sig = sig["signature"]
            safe_func_name = func_name.replace("::", "_")
            
            ret_type = self._extract_return_type(original_sig)
            cc = self._extract_calling_convention(original_sig)
            
            # Check if calling convention is explicitly in the signature
            has_explicit_cc = any(cc_kw in original_sig for cc_kw in ['__cdecl', '__stdcall', '__fastcall', '__thiscall'])
            
            lines = []
            lines.append(f"// Calling function for: {func_name} @ 0x{ea:X}")
            
            # Apply consistent pointer spacing to signature comment
            formatted_sig = re.sub(r'\*([a-zA-Z_])', r'* \1', original_sig)
            lines.append(f"// Original signature: {formatted_sig}")
            lines.append("")
            
            paren_start = original_sig.rfind('(')
            paren_end = original_sig.rfind(')')
            
            if paren_start >= 0 and paren_end > paren_start:
                params_str = original_sig[paren_start+1:paren_end].strip()
                parsed_params = self._parse_and_clean_params(original_sig)
                
                call_params_list = []
                if parsed_params:
                    for p in parsed_params:
                        call_params_list.append(p["name"])
                
                call_params = ", ".join(call_params_list) if call_params_list else ""
                
                # If no explicit calling convention, use decltype approach (cleaner!)
                if not has_explicit_cc:
                    # decltype approach is much cleaner when calling convention is implicit
                    formatted_params = re.sub(r'\*([a-zA-Z_])', r'* \1', params_str)
                    lines.append(f"{ret_type} {safe_func_name}({formatted_params})")
                    lines.append("{")
                    
                    if ret_type.strip() in ("void", "VOID"):
                        lines.append(f"    ((decltype(&{safe_func_name}))(0x{ea:X}))({call_params});")
                    else:
                        lines.append(f"    return ((decltype(&{safe_func_name}))(0x{ea:X}))({call_params});")
                else:
                    # Use explicit function pointer type when calling convention is present
                    type_list = []
                    if parsed_params:
                        for p in parsed_params:
                            type_list.append(p["type"])
                    
                    if type_list:
                        typedef_param_str = ", ".join(type_list)
                        # Add space after asterisks for proper C formatting
                        typedef_param_str = typedef_param_str.replace("*,", "* ,").replace("*)", "* )")
                    else:
                        typedef_param_str = "void"
                    
                    # Apply consistent pointer spacing to parameters
                    formatted_params = re.sub(r'\*([a-zA-Z_])', r'* \1', params_str)
                    
                    lines.append(f"{ret_type} {cc} {safe_func_name}({formatted_params})")
                    lines.append("{")
                    
                    if ret_type.strip() in ("void", "VOID"):
                        lines.append(f"    ((void({cc}*)({typedef_param_str}))0x{ea:X})({call_params});")
                    else:
                        lines.append(f"    return (({ret_type}({cc}*)({typedef_param_str}))0x{ea:X})({call_params});")
            else:
                params_str = "void"
                call_params = ""
                
                if not has_explicit_cc:
                    lines.append(f"{ret_type} {safe_func_name}({params_str})")
                    lines.append("{")
                    
                    if ret_type.strip() in ("void", "VOID"):
                        lines.append(f"    ((decltype(&{safe_func_name}))(0x{ea:X}))();")
                    else:
                        lines.append(f"    return ((decltype(&{safe_func_name}))(0x{ea:X}))();")
                else:
                    lines.append(f"{ret_type} {cc} {safe_func_name}({params_str})")
                    lines.append("{")
                    
                    if ret_type.strip() in ("void", "VOID"):
                        lines.append(f"    ((void({cc}*)())0x{ea:X})();")
                    else:
                        lines.append(f"    return (({ret_type}({cc}*)())0x{ea:X})();")
            
            lines.append("}")
            
            return "\n".join(lines)
            
        except Exception as e:
            idaapi.msg(f"[CodeGen] Exception: {e}\n")
            return None


class CodeGenForm(idaapi.PluginForm):
    """Main form for the code generator plugin"""
    
    def __init__(self, analyzer):
        super().__init__()
        self.analyzer = analyzer
        self.parent = None
    
    def OnCreate(self, form):
        """Initialize form"""
        try:
            self.parent = self.FormToPyQtWidget(form)
            self.init_ui()
        except Exception as e:
            idaapi.msg(f"[CodeGen] Form creation error: {e}\n")
    
    def init_ui(self):
        """Setup UI components"""
        if self.parent is None:
            return
            
        layout = QtWidgets.QVBoxLayout()
        
        # Title
        title = QtWidgets.QLabel("Code Generator")
        title_font = title.font()
        title_font.setPointSize(12)
        title_font.setBold(True)
        title.setFont(title_font)
        layout.addWidget(title)
        
        # Instructions
        instructions = QtWidgets.QLabel(
            "Position cursor in a function, then:\n"
            "• Generate Detours Hook - Create Detours hooking code\n"
            "• Generate Calling Function - Create function pointer wrapper"
        )
        layout.addWidget(instructions)
        layout.addSpacing(10)
        
        # Buttons
        btn_layout = QtWidgets.QHBoxLayout()
        
        gen_hook_btn = QtWidgets.QPushButton("Generate Detours Hook")
        gen_hook_btn.clicked.connect(self.generate_hook)
        btn_layout.addWidget(gen_hook_btn)
        
        gen_call_btn = QtWidgets.QPushButton("Generate Calling Function")
        gen_call_btn.clicked.connect(self.generate_calling)
        btn_layout.addWidget(gen_call_btn)
        
        layout.addLayout(btn_layout)
        layout.addSpacing(10)
        
        # Output text
        self.output_text = QtWidgets.QTextEdit()
        self.output_text.setReadOnly(True)
        self.output_text.setFont(QtGui.QFont("Courier", 9))
        self.output_text.setText("Ready. Position cursor in a function and click a button.")
        layout.addWidget(self.output_text)
        
        self.parent.setLayout(layout)
    
    def generate_hook(self):
        """Generate Detours hook for current function"""
        try:
            ea = idc.get_screen_ea()
            if ea == idaapi.BADADDR:
                self.output_text.setText("Error: Position cursor in a function")
                return
            
            func = idaapi.get_func(ea)
            if not func:
                self.output_text.setText("Error: Position cursor in a valid function")
                return
            
            code = self.analyzer.generate_detours_hook(func.start_ea)
            if code:
                self.output_text.setText(code)
                idaapi.msg("[CodeGen] Hook generated successfully!\n")
            else:
                self.output_text.setText("Error: Failed to generate hook code")
            
        except Exception as e:
            self.output_text.setText(f"Error: {str(e)}")
            idaapi.msg(f"[CodeGen] Error: {e}\n")
    
    def generate_calling(self):
        """Generate calling function for current function"""
        try:
            ea = idc.get_screen_ea()
            if ea == idaapi.BADADDR:
                self.output_text.setText("Error: Position cursor in a function")
                return
            
            func = idaapi.get_func(ea)
            if not func:
                self.output_text.setText("Error: Position cursor in a valid function")
                return
            
            code = self.analyzer.generate_calling_function(func.start_ea)
            if code:
                self.output_text.setText(code)
                idaapi.msg("[CodeGen] Calling function generated successfully!\n")
            else:
                self.output_text.setText("Error: Failed to generate calling function")
            
        except Exception as e:
            self.output_text.setText(f"Error: {str(e)}")
            idaapi.msg(f"[CodeGen] Error: {e}\n")
    
    def OnClose(self, form):
        """Handle form close"""
        pass


class CodeGenPlugin(idaapi.plugin_t):
    """Main plugin class for IDA 9.1"""
    
    flags = idaapi.PLUGIN_KEEP
    comment = "Code Generator - Generate Detours hooks and calling functions"
    help = "Generate code for hooking and calling functions"
    
    def __init__(self):
        super().__init__()
        self.analyzer = DetoursFunctionAnalyzer()
        self.form = None
    
    def init(self):
        """Initialize plugin"""
        return idaapi.PLUGIN_OK
    
    def run(self, arg):
        """Run plugin"""
        try:
            if self.form is None:
                self.form = CodeGenForm(self.analyzer)
            
            self.form.Show("Code Generator")
        except Exception as e:
            idaapi.msg(f"[CodeGen] Error: {e}\n")
    
    def term(self):
        """Cleanup"""
        pass


# Plugin registration
def PLUGIN_ENTRY():
    """Entry point for IDA plugin"""
    return CodeGenPlugin()
