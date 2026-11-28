#include "fivem_rage.h"
#include <cstdio>
#include <cstring>

namespace rage {

Offsets::Offsets() {
    std::strcpy(sigPedFactory,  "48 8B 05 ?? ?? ?? ?? 33 FF 48 85 C0");
    std::strcpy(sigPedFactory2, "48 8B 05 ?? ?? ?? ?? 48 85 C0 74 ?? 8B 48");
    std::strcpy(sigReplay,     "48 8B 05 ?? ?? ?? ?? 48 8B D8 48 85 C0");
    std::strcpy(sigReplay2,    "48 8B 05 ?? ?? ?? ?? 48 8B C8 48 85 C0");
    std::strcpy(sigReplay3,    "48 8B 05 ?? ?? ?? ?? 48 8B ?? 48 85 C0 74 ?? 48 8B");
    std::strcpy(sigViewMatrix,  "48 8D 15 ?? ?? ?? ?? 48 8D 4C 24 ?? E8");
    std::strcpy(sigViewMatrix2, "48 8D 15 ?? ?? ?? ?? 48 8D 0D ?? ?? ?? ?? E8");
    std::strcpy(sigViewMatrix3, "48 8D 15 ?? ?? ?? ?? 48 8B CD E8");

    pedNav       = 0x30;
    navPos       = 0x50;
    pedHealth    = 0x280;
    pedMaxHealth = 0x2A0;
    pedArmor     = 0x14B8;
    pedType      = 0x10A8;

    factoryLocal = 0x08;

    replayPedIface = 0x18;
    pedIfaceList   = 0x100;
    listArr        = 0x00;
    listCount      = 0x08;

    vmOffset = 0x24C;

    std::strcpy(targetHint, "GTAProcess");
}

static uint32_t ParseHex(const char* s) {
    uint32_t v = 0;
    if (s[0] == '0' && (s[1] == 'x' || s[1] == 'X')) s += 2;
    while (*s) {
        char c = *s++;
        v <<= 4;
        if (c >= '0' && c <= '9') v |= static_cast<uint32_t>(c - '0');
        else if (c >= 'a' && c <= 'f') v |= static_cast<uint32_t>(c - 'a' + 10);
        else if (c >= 'A' && c <= 'F') v |= static_cast<uint32_t>(c - 'A' + 10);
        else break;
    }
    return v;
}

bool LoadOffsets(const std::string& path, Offsets& off) {
    FILE* f = fopen(path.c_str(), "r");
    if (!f) return false;
    off = Offsets();
    char line[256];
    while (fgets(line, sizeof line, f)) {
        if (line[0] == '#' || line[0] == '\n' || line[0] == '\r') continue;
        char key[64]{}, val[192]{};
        if (sscanf(line, " %63[^=]= %191[^\r\n]", key, val) != 2) continue;
        char* k = key; while (*k == ' ') ++k;
        char* v = val; while (*v == ' ') ++v;
        size_t kl = strlen(k); while (kl && k[kl-1] == ' ') k[--kl] = 0;
        size_t vl = strlen(v); while (vl && v[vl-1] == ' ') v[--vl] = 0;

        if (!strcmp(k, "sig_pedfactory"))    strncpy(off.sigPedFactory, v, 127);
        else if (!strcmp(k, "sig_pedfactory2")) strncpy(off.sigPedFactory2, v, 127);
        else if (!strcmp(k, "sig_replay"))   strncpy(off.sigReplay, v, 127);
        else if (!strcmp(k, "sig_replay2"))  strncpy(off.sigReplay2, v, 127);
        else if (!strcmp(k, "sig_replay3"))  strncpy(off.sigReplay3, v, 127);
        else if (!strcmp(k, "sig_viewmatrix")) strncpy(off.sigViewMatrix, v, 127);
        else if (!strcmp(k, "sig_viewmatrix2")) strncpy(off.sigViewMatrix2, v, 127);
        else if (!strcmp(k, "sig_viewmatrix3")) strncpy(off.sigViewMatrix3, v, 127);
        else if (!strcmp(k, "ped_nav"))        off.pedNav = ParseHex(v);
        else if (!strcmp(k, "nav_pos"))        off.navPos = ParseHex(v);
        else if (!strcmp(k, "ped_health"))     off.pedHealth = ParseHex(v);
        else if (!strcmp(k, "ped_maxhealth"))  off.pedMaxHealth = ParseHex(v);
        else if (!strcmp(k, "ped_armor"))      off.pedArmor = ParseHex(v);
        else if (!strcmp(k, "ped_type"))        off.pedType = ParseHex(v);
        else if (!strcmp(k, "factory_local"))   off.factoryLocal = ParseHex(v);
        else if (!strcmp(k, "replay_pediface")) off.replayPedIface = ParseHex(v);
        else if (!strcmp(k, "pediface_list"))   off.pedIfaceList = ParseHex(v);
        else if (!strcmp(k, "list_arr"))        off.listArr = ParseHex(v);
        else if (!strcmp(k, "list_count"))      off.listCount = ParseHex(v);
        else if (!strcmp(k, "vm_offset"))       off.vmOffset = ParseHex(v);
        else if (!strcmp(k, "target_hint"))     strncpy(off.targetHint, v, 63);
    }
    fclose(f);
    return true;
}

void SaveDefaultOffsets(const std::string& path) {
    FILE* f = fopen(path.c_str(), "w");
    if (!f) return;
    Offsets d;
    fprintf(f, "# FiveM / GTA V RAGE engine offsets\n");
    fprintf(f, "# sig taranir, bulunamazsa bu dosyadaki degerler kullanilir\n");
    fprintf(f, "# FiveM GTA build degisince guncelle\n\n");
    fprintf(f, "target_hint = %s\n\n", d.targetHint);
    fprintf(f, "# sig patterns (hex, ?? = wildcard)\n");
    fprintf(f, "sig_pedfactory = %s\n", d.sigPedFactory);
    fprintf(f, "sig_pedfactory2 = %s\n", d.sigPedFactory2);
    fprintf(f, "sig_replay = %s\n", d.sigReplay);
    fprintf(f, "sig_replay2 = %s\n", d.sigReplay2);
    fprintf(f, "sig_replay3 = %s\n", d.sigReplay3);
    fprintf(f, "sig_viewmatrix = %s\n", d.sigViewMatrix);
    fprintf(f, "sig_viewmatrix2 = %s\n", d.sigViewMatrix2);
    fprintf(f, "sig_viewmatrix3 = %s\n\n", d.sigViewMatrix3);
    fprintf(f, "# CPed\n");
    fprintf(f, "ped_nav = 0x%X\n", d.pedNav);
    fprintf(f, "nav_pos = 0x%X\n", d.navPos);
    fprintf(f, "ped_health = 0x%X\n", d.pedHealth);
    fprintf(f, "ped_maxhealth = 0x%X\n", d.pedMaxHealth);
    fprintf(f, "ped_armor = 0x%X\n", d.pedArmor);
    fprintf(f, "ped_type = 0x%X\n\n", d.pedType);
    fprintf(f, "# CPedFactory\n");
    fprintf(f, "factory_local = 0x%X\n\n", d.factoryLocal);
    fprintf(f, "# CReplayInterface -> CPedInterface -> CPedList\n");
    fprintf(f, "replay_pediface = 0x%X\n", d.replayPedIface);
    fprintf(f, "pediface_list = 0x%X\n", d.pedIfaceList);
    fprintf(f, "list_arr = 0x%X\n", d.listArr);
    fprintf(f, "list_count = 0x%X\n\n", d.listCount);
    fprintf(f, "# ViewMatrix\n");
    fprintf(f, "vm_offset = 0x%X\n", d.vmOffset);
    fclose(f);
}

}  // namespace rage
