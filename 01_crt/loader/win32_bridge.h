#ifndef MWINE_WIN32_BRIDGE_H
#define MWINE_WIN32_BRIDGE_H

void win32_bridge_set_image_base(void* base);
void* win32_bridge_resolve(const char* dll_name, const char* func_name);

#endif
