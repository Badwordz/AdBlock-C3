#pragma once
#include <cstdint>
#include <cstring>
#include <cstdio>
typedef int esp_err_t;
struct esp_partition_t { uint32_t size; uint8_t* mem; };
typedef int esp_partition_mmap_handle_t; enum { ESP_PARTITION_MMAP_DATA };
extern long norErr, eraseErr;
inline esp_err_t esp_partition_erase_range(const esp_partition_t* p, size_t off, size_t len){ if(off%4096||len%4096||off+len>p->size){eraseErr++;return 1;} memset(p->mem+off,0xFF,len); return 0;}
inline esp_err_t esp_partition_write(const esp_partition_t* p, size_t off, const void* src, size_t len){ if(off+len>p->size) return 1; const uint8_t* s=(const uint8_t*)src; for(size_t i=0;i<len;i++){ if((p->mem[off+i]&s[i])!=s[i]) norErr++; p->mem[off+i]&=s[i]; } return 0;}
inline esp_err_t esp_partition_mmap(const esp_partition_t* p,size_t off,size_t sz,int,const void** out,esp_partition_mmap_handle_t* h){ if(off+sz>p->size) return 1; *out=p->mem+off; *h=1; return 0;}
inline void esp_partition_munmap(esp_partition_mmap_handle_t){}
