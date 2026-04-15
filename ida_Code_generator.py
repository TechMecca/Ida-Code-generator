"""
IDA 9.1 Code Generator Plugin - With Settings
Automatically generates code for hooking and calling functions
with proper calling convention handling (__thiscall, __cdecl, __stdcall, etc.)

Features:
- Generate Detours hook code
- Generate function pointers to call functions at specific addresses
- Intelligent parameter name handling
- Proper type extraction and cleanup
- Configurable settings window

Compatible with IDA 9.1+
"""

import idaapi
import idautils
import idc
import re
import json
import os
from PyQt5 import QtWidgets, QtGui, QtCore

# Plugin metadata
__author__ = "Tech Mecca"
__version__ = "2.1.0"


class PluginSettings:
    """Manages plugin settings with IDA database persistence"""
    
    SETTINGS_KEY = "CodeGen_Settings"
    
    DEFAULT_SETTINGS = {
        "include_comments": True,
        "auto_copy_clipboard": False,
        "include_detours_code": True,
        "include_typedef": True,
        "include_original_comment": True,
        "hook_framework": "detours",  # detours or memhook
    }
    
    def __init__(self):
        self.settings = self.DEFAULT_SETTINGS.copy()
        self.load_settings()
    
    def load_settings(self):
        """Load settings from IDA database"""
        try:
            settings_str = idaapi.get_database_option(self.SETTINGS_KEY, "")
            if settings_str:
                loaded = json.loads(settings_str)
                self.settings.update(loaded)
                idaapi.msg("[CodeGen] Settings loaded from database\n")
        except:
            idaapi.msg("[CodeGen] Using default settings\n")
    
    def save_settings(self):
        """Save settings to IDA database"""
        try:
            settings_str = json.dumps(self.settings)
            idaapi.set_database_option(self.SETTINGS_KEY, settings_str)
            idaapi.msg("[CodeGen] Settings saved\n")
        except Exception as e:
            idaapi.msg(f"[CodeGen] Error saving settings: {e}\n")
    
    def get(self, key, default=None):
        """Get a setting value"""
        return self.settings.get(key, default if default is not None else self.DEFAULT_SETTINGS.get(key))
    
    def set(self, key, value):
        """Set a setting value"""
        self.settings[key] = value
    
    def reset_defaults(self):
        """Reset all settings to defaults"""
        self.settings = self.DEFAULT_SETTINGS.copy()
        self.save_settings()


class SettingsDialog(QtWidgets.QDialog):
    """Settings dialog for the code generator"""
    
    def __init__(self, settings, parent=None):
        super().__init__(parent)
        self.settings = settings
        self.setWindowTitle("Code Generator Settings")
        self.setModal(True)
        self.setMinimumWidth(450)
        self.init_ui()
    
    def init_ui(self):
        """Initialize UI components"""
        layout = QtWidgets.QVBoxLayout()
        
        # Title
        title = QtWidgets.QLabel("Code Generator Settings")
        title_font = title.font()
        title_font.setPointSize(11)
        title_font.setBold(True)
        title.setFont(title_font)
        layout.addWidget(title)
        
        # Scroll area for settings
        scroll = QtWidgets.QScrollArea()
        scroll.setWidgetResizable(True)
        scroll_widget = QtWidgets.QWidget()
        scroll_layout = QtWidgets.QVBoxLayout()
        
        # Output Options Group
        output_group = QtWidgets.QGroupBox("Output Options")
        output_layout = QtWidgets.QVBoxLayout()
        
        # Hook Type Selection
        hook_type_layout = QtWidgets.QHBoxLayout()
        hook_type_label = QtWidgets.QLabel("Hook Framework:")
        self.hook_type_combo = QtWidgets.QComboBox()
        self.hook_type_combo.addItems(["Windows Detours", "MinHook", "ByteWeaver Hook"])
        current_hook_type = self.settings.get("hook_framework")
        if current_hook_type == "detours":
            index = 0
        elif current_hook_type == "minhook":
            index = 1
        else:  # byteweaver
            index = 2
        self.hook_type_combo.setCurrentIndex(index)
        self.hook_type_combo.currentIndexChanged.connect(self.auto_save_settings)
        hook_type_layout.addWidget(hook_type_label)
        hook_type_layout.addWidget(self.hook_type_combo)
        hook_type_layout.addStretch()
        output_layout.addLayout(hook_type_layout)
        output_layout.addSpacing(5)
        
        self.include_comments_check = QtWidgets.QCheckBox("Include Comments in Generated Code")
        self.include_comments_check.setChecked(self.settings.get("include_comments"))
        self.include_comments_check.stateChanged.connect(self.auto_save_settings)
        output_layout.addWidget(self.include_comments_check)
        
        self.include_typedef_check = QtWidgets.QCheckBox("Include Typedef Declarations")
        self.include_typedef_check.setChecked(self.settings.get("include_typedef"))
        self.include_typedef_check.stateChanged.connect(self.auto_save_settings)
        output_layout.addWidget(self.include_typedef_check)
        
        self.include_original_check = QtWidgets.QCheckBox("Include Original Signature Comment")
        self.include_original_check.setChecked(self.settings.get("include_original_comment"))
        self.include_original_check.stateChanged.connect(self.auto_save_settings)
        output_layout.addWidget(self.include_original_check)
        
        output_group.setLayout(output_layout)
        scroll_layout.addWidget(output_group)
        
        # Hook Options Group
        features_group = QtWidgets.QGroupBox("Hook Options")
        features_layout = QtWidgets.QVBoxLayout()
        
        self.include_detours_check = QtWidgets.QCheckBox("Include Framework Setup Code")
        self.include_detours_check.setChecked(self.settings.get("include_detours_code"))
        self.include_detours_check.stateChanged.connect(self.auto_save_settings)
        features_layout.addWidget(self.include_detours_check)
        
        self.auto_copy_check = QtWidgets.QCheckBox("Auto-Copy Generated Code to Clipboard")
        self.auto_copy_check.setChecked(self.settings.get("auto_copy_clipboard"))
        self.auto_copy_check.stateChanged.connect(self.auto_save_settings)
        features_layout.addWidget(self.auto_copy_check)
        
        features_group.setLayout(features_layout)
        scroll_layout.addWidget(features_group)
        
        scroll_layout.addStretch()
        scroll_widget.setLayout(scroll_layout)
        scroll.setWidget(scroll_widget)
        layout.addWidget(scroll)
        
        # Status label for auto-save
        self.status_label = QtWidgets.QLabel("✓ Settings auto-save enabled")
        self.status_label.setStyleSheet("color: green; font-size: 9pt;")
        layout.addWidget(self.status_label)
        
        # Button layout
        button_layout = QtWidgets.QHBoxLayout()
        
        reset_btn = QtWidgets.QPushButton("Reset to Defaults")
        reset_btn.clicked.connect(self.reset_defaults)
        button_layout.addWidget(reset_btn)
        
        button_layout.addStretch()
        
        ok_btn = QtWidgets.QPushButton("OK")
        ok_btn.clicked.connect(self.accept)
        button_layout.addWidget(ok_btn)
        
        cancel_btn = QtWidgets.QPushButton("Cancel")
        cancel_btn.clicked.connect(self.reject)
        button_layout.addWidget(cancel_btn)
        
        layout.addLayout(button_layout)
        
        self.setLayout(layout)
    
    def auto_save_settings(self):
        """Automatically save settings when they change"""
        try:
            hook_framework_index = self.hook_type_combo.currentIndex()
            if hook_framework_index == 0:
                framework = "detours"
            elif hook_framework_index == 1:
                framework = "minhook"
            else:  # 2
                framework = "byteweaver"
            
            self.settings.set("hook_framework", framework)
            self.settings.set("include_comments", self.include_comments_check.isChecked())
            self.settings.set("include_typedef", self.include_typedef_check.isChecked())
            self.settings.set("include_original_comment", self.include_original_check.isChecked())
            self.settings.set("include_detours_code", self.include_detours_check.isChecked())
            self.settings.set("auto_copy_clipboard", self.auto_copy_check.isChecked())
            
            self.settings.save_settings()
            
            # Show status message
            self.status_label.setText("✓ Settings auto-saved")
            self.status_label.setStyleSheet("color: green; font-size: 9pt;")
            
            # Clear message after 2 seconds
            QtCore.QTimer.singleShot(2000, lambda: self.status_label.setText("✓ Settings auto-save enabled"))
        except Exception as e:
            self.status_label.setText(f"✗ Error saving: {e}")
            self.status_label.setStyleSheet("color: red; font-size: 9pt;")
    
    def reset_defaults(self):
        """Reset settings to defaults"""
        reply = QtWidgets.QMessageBox.question(
            self,
            "Reset Settings",
            "Are you sure you want to reset all settings to defaults?",
            QtWidgets.QMessageBox.Yes | QtWidgets.QMessageBox.No
        )
        
        if reply == QtWidgets.QMessageBox.Yes:
            self.settings.reset_defaults()
            # Reload UI with defaults
            self.init_ui()
    
    def accept(self):
        """Close settings dialog (settings are already auto-saved)"""
        super().accept()


class DetoursFunctionAnalyzer:
    """Analyzes functions and generates Detours hook code"""
    
    def __init__(self, settings):
        self.settings = settings
    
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
        
        for i, param in enumerate(params, 1):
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
                new_params.append(f"{param} a{i}")
        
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
        
        param_str = param_str.replace(' *', '*').replace('* ', ' *').replace('*', '* ')
        param_str = param_str.replace(' &', '&').replace('& ', ' &').replace('&', '& ')
        param_str = param_str.replace('const *', 'const *').replace('const &', 'const &')
        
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
                continue
            
            if '//' in param:
                param = param.split('//')[0].strip()
            
            param = self._clean_type_names(param)
            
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
            ret_type = before_paren[:cc_idx].strip()
        else:
            words = before_paren.split()
            if len(words) > 1:
                ret_type = " ".join(words[:-1])
            else:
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
        """Generate hook code based on selected framework"""
        framework = self.settings.get("hook_framework")
        
        if framework == "minhook":
            return self.generate_minhook_hook(ea)
        elif framework == "byteweaver":
            return self.generate_byteweaver_hook(ea)
        else:
            return self.generate_windows_detours_hook(ea)
    
    def generate_windows_detours_hook(self, ea):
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
            
            if self.settings.get("include_original_comment"):
                lines.append(f"// Original function: {func_name} @ 0x{ea:X}")
                formatted_sig = re.sub(r'\*([a-zA-Z_])', r'* \1', original_sig)
                lines.append(f"// Signature from IDA: {formatted_sig}")
                lines.append("")
            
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
                
                if self.settings.get("include_typedef"):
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
                brace_style = self.settings.get("brace_style")
                if brace_style == "kr":
                    lines[-1] += " {"
                else:
                    lines.append("{")
                
                if self.settings.get("include_comments"):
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
                brace_style = self.settings.get("brace_style")
                if brace_style == "kr":
                    lines[-1] += " {"
                else:
                    lines.append("{")
                
                if self.settings.get("include_comments"):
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
            
            if self.settings.get("include_detours_code"):
                lines.append("")
                lines.append(f"DetourTransactionBegin();")
                lines.append(f"DetourUpdateThread(GetCurrentThread());")
                lines.append(f"DetourAttach((PVOID*)&Original{safe_func_name}, (PVOID){hooked_func_name});")
                lines.append(f"DetourTransactionCommit();")
            
            return "\n".join(lines)
            
        except Exception as e:
            idaapi.msg(f"[CodeGen] Exception: {e}\n")
            return None
    
    def generate_minhook_hook(self, ea):
        """Generate MinHook hook code"""
        try:
            idaapi.msg(f"[CodeGen] Generating MemHook hook for 0x{ea:X}\n")
            sig = self.get_function_signature(ea)
            
            if not sig or not sig.get('signature'):
                return None
            
            func_name = sig["name"]
            original_sig = sig["signature"]
            safe_func_name = func_name.replace("::", "_")
            
            is_thiscall = "__thiscall" in original_sig
            ret_type = self._extract_return_type(original_sig)
            parsed_params = self._parse_and_clean_params(original_sig)
            
            lines = []
            
            if self.settings.get("include_original_comment"):
                lines.append(f"// Original function: {func_name} @ 0x{ea:X}")
                formatted_sig = re.sub(r'\*([a-zA-Z_])', r'* \1', original_sig)
                lines.append(f"// Signature from IDA: {formatted_sig}")
                lines.append("")
            
            # Generate typedef for function pointer
            if self.settings.get("include_typedef"):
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
                    
                    if parsed_params:
                        param_list = [p["full"] for p in parsed_params]
                        params_str = ", ".join(param_list)
                    else:
                        params_str = "void"
                    
                    lines.append(f"typedef {ret_type_for_typedef} ({cc}* Original{safe_func_name}Fn_t)({params_str});")
                    lines.append(f"Original{safe_func_name}Fn_t Original{safe_func_name} = nullptr;")
                    lines.append("")
            
            hooked_func_name = f"{safe_func_name}Hk"
            
            if is_thiscall:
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
                
                if self.settings.get("include_comments"):
                    lines.append(f"    // TODO: Add hook logic here")
                    lines.append(f"    ")
                
                # For MemHook, we call the original function stored in the typedef pointer
                call_params = "_this"
                for p in other_params:
                    call_params += f", {p['name']}"
                
                if ret_type.strip() in ("void", "VOID"):
                    lines.append(f"    Original{safe_func_name}({call_params});")
                else:
                    lines.append(f"    return Original{safe_func_name}({call_params});")
            else:
                if parsed_params:
                    hooked_params = [p["full"] for p in parsed_params]
                    hooked_param_str = ", ".join(hooked_params)
                else:
                    hooked_param_str = "void"
                
                cc = self._extract_calling_convention(original_sig)
                lines.append(f"{ret_type} {cc} {hooked_func_name}({hooked_param_str})")
                lines.append("{")
                
                if self.settings.get("include_comments"):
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
            
            if self.settings.get("include_detours_code"):
                # MemHook/MinHook attach code
                lines.append("// MinHook setup code:")
                lines.append("MH_Initialize();")
                lines.append(f"MH_CreateHook((LPVOID)0x{ea:X}, (LPVOID){hooked_func_name}, (LPVOID*)&Original{safe_func_name});")
                lines.append(f"MH_EnableHook((LPVOID)0x{ea:X});")
            
            return "\n".join(lines)
            
        except Exception as e:
            idaapi.msg(f"[CodeGen] Exception: {e}\n")
            return None
    
    def generate_byteweaver_hook(self, ea):
        """Generate ByteWeaver hook code using macros"""
        try:
            idaapi.msg(f"[CodeGen] Generating ByteWeaver hook for 0x{ea:X}\n")
            sig = self.get_function_signature(ea)
            
            if not sig or not sig.get('signature'):
                return None
            
            func_name = sig["name"]
            original_sig = sig["signature"]
            safe_func_name = func_name.replace("::", "_")
            
            is_thiscall = "__thiscall" in original_sig
            ret_type = self._extract_return_type(original_sig)
            parsed_params = self._parse_and_clean_params(original_sig)
            cc = self._extract_calling_convention(original_sig)
            
            lines = []
            
            if self.settings.get("include_original_comment"):
                lines.append(f"// Original function: {func_name} @ 0x{ea:X}")
                formatted_sig = re.sub(r'\*([a-zA-Z_])', r'* \1', original_sig)
                lines.append(f"// Signature from IDA: {formatted_sig}")
                lines.append("")
            
            # Build parameter list for macro
            if parsed_params:
                if is_thiscall:
                    # For __thiscall, skip the first parameter (this) - macro handles it
                    param_list = [p["full"] for p in parsed_params[1:]]
                else:
                    param_list = [p["full"] for p in parsed_params]
                params_str = ", ".join(param_list)
            else:
                params_str = ""
            
            # Generate appropriate DECLARE_HOOK macro
            if is_thiscall:
                # Build macro call - only add params if there are actual parameters
                if params_str:
                    lines.append(f"DECLARE_HOOK_THISCALL({safe_func_name}, {ret_type}, __fastcall, {params_str});")
                else:
                    lines.append(f"DECLARE_HOOK_THISCALL({safe_func_name}, {ret_type}, __fastcall);")
            else:
                # For non-thiscall, check if we can use SIMPLE version (matching calling conventions)
                if params_str:
                    lines.append(f"DECLARE_HOOK_SIMPLE({safe_func_name}, {ret_type}, {cc}, {params_str});")
                else:
                    lines.append(f"DECLARE_HOOK_SIMPLE({safe_func_name}, {ret_type}, {cc});")

            
            lines.append("")
            
            # Generate hook implementation
            if is_thiscall:
                # For __thiscall, macro adds p_this and edx automatically
                if parsed_params and len(parsed_params) > 1:
                    other_params = parsed_params[1:]
                    other_param_str = ", " + ", ".join([p["full"] for p in other_params])
                else:
                    other_param_str = ""
                
                hooked_sig = f"{ret_type} __fastcall {safe_func_name}Hook(const void* p_this, int edx{other_param_str})"
            else:
                if params_str:
                    hooked_sig = f"{ret_type} {cc} {safe_func_name}Hook({params_str})"
                else:
                    hooked_sig = f"{ret_type} {cc} {safe_func_name}Hook()"
            
            lines.append(hooked_sig)
            lines.append("{")
            
            if self.settings.get("include_comments"):
                lines.append(f"    // TODO: Add hook logic here")
                lines.append(f"    ")
            
            # Generate call to original
            if is_thiscall:
                # For __thiscall, only pass p_this + other params
                if parsed_params and len(parsed_params) > 1:
                    other_params = parsed_params[1:]
                    call_params = "p_this, " + ", ".join([p["name"] for p in other_params])
                else:
                    call_params = "p_this"
            else:
                if parsed_params:
                    call_params = ", ".join([p["name"] for p in parsed_params])
                else:
                    call_params = ""
            
            if ret_type.strip() in ("void", "VOID"):
                lines.append(f"    {safe_func_name}Original({call_params});")
            else:
                lines.append(f"    return {safe_func_name}Original({call_params});")
            
            lines.append("}")
            lines.append("")
            
            if self.settings.get("include_detours_code"):
                lines.append(f"INSTALL_HOOK_ADDRESS({safe_func_name}, 0x{ea:X});")
                lines.append(f"ByteWeaver::MemoryManager::ApplyMod(\"{safe_func_name}\");")
            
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
            
            has_explicit_cc = any(cc_kw in original_sig for cc_kw in ['__cdecl', '__stdcall', '__fastcall', '__thiscall'])
            
            lines = []
            
            if self.settings.get("include_original_comment"):
                lines.append(f"// Calling function for: {func_name} @ 0x{ea:X}")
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
                
                if not has_explicit_cc:
                    formatted_params = re.sub(r'\*([a-zA-Z_])', r'* \1', params_str)
                    lines.append(f"{ret_type} {safe_func_name}({formatted_params})")
                    brace_style = self.settings.get("brace_style")
                    if brace_style == "kr":
                        lines[-1] += " {"
                    else:
                        lines.append("{")
                    
                    if ret_type.strip() in ("void", "VOID"):
                        lines.append(f"    ((decltype(&{safe_func_name}))(0x{ea:X}))({call_params});")
                    else:
                        lines.append(f"    return ((decltype(&{safe_func_name}))(0x{ea:X}))({call_params});")
                else:
                    type_list = []
                    if parsed_params:
                        for p in parsed_params:
                            type_list.append(p["type"])
                    
                    if type_list:
                        typedef_param_str = ", ".join(type_list)
                        typedef_param_str = typedef_param_str.replace("*,", "* ,").replace("*)", "* )")
                    else:
                        typedef_param_str = "void"
                    
                    formatted_params = re.sub(r'\*([a-zA-Z_])', r'* \1', params_str)
                    
                    lines.append(f"{ret_type} {cc} {safe_func_name}({formatted_params})")
                    brace_style = self.settings.get("brace_style")
                    if brace_style == "kr":
                        lines[-1] += " {"
                    else:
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
                    brace_style = self.settings.get("brace_style")
                    if brace_style == "kr":
                        lines[-1] += " {"
                    else:
                        lines.append("{")
                    
                    if ret_type.strip() in ("void", "VOID"):
                        lines.append(f"    ((decltype(&{safe_func_name}))(0x{ea:X}))();")
                    else:
                        lines.append(f"    return ((decltype(&{safe_func_name}))(0x{ea:X}))();")
                else:
                    lines.append(f"{ret_type} {cc} {safe_func_name}({params_str})")
                    brace_style = self.settings.get("brace_style")
                    if brace_style == "kr":
                        lines[-1] += " {"
                    else:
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
    
    def __init__(self, analyzer, settings):
        super().__init__()
        self.analyzer = analyzer
        self.settings = settings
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
        
        settings_btn = QtWidgets.QPushButton("⚙ Settings")
        settings_btn.clicked.connect(self.open_settings)
        btn_layout.addWidget(settings_btn)
        
        layout.addLayout(btn_layout)
        layout.addSpacing(10)
        
        # Output text
        self.output_text = QtWidgets.QTextEdit()
        self.output_text.setReadOnly(True)
        self.output_text.setFont(QtGui.QFont("Courier", 9))
        self.output_text.setText("Ready. Position cursor in a function and click a button.")
        layout.addWidget(self.output_text)
        
        self.parent.setLayout(layout)
    
    def open_settings(self):
        """Open settings dialog"""
        dialog = SettingsDialog(self.settings, self.parent)
        dialog.exec_()
    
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
                
                if self.settings.get("auto_copy_clipboard"):
                    clipboard = QtWidgets.QApplication.clipboard()
                    clipboard.setText(code)
                    idaapi.msg("[CodeGen] Code copied to clipboard!\n")
                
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
                
                if self.settings.get("auto_copy_clipboard"):
                    clipboard = QtWidgets.QApplication.clipboard()
                    clipboard.setText(code)
                    idaapi.msg("[CodeGen] Code copied to clipboard!\n")
                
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
    help = "Generate code for hooking and calling functions with customizable settings"
    wanted_name = "Code Generator"
    
    def __init__(self):
        super().__init__()
        self.settings = PluginSettings()
        self.analyzer = DetoursFunctionAnalyzer(self.settings)
        self.form = None
    
    def init(self):
        """Initialize plugin"""
        return idaapi.PLUGIN_OK
    
    def run(self, arg):
        """Run plugin"""
        try:
            if self.form is None:
                self.form = CodeGenForm(self.analyzer, self.settings)
            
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