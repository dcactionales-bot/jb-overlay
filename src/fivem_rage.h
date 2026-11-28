#pragma once
// fivem_rage.h — RAGE engine (GTA V) structures for external read.
// Offsets configurable via fivem_offsets.cfg.

#include <cstdint>
#include <string>

namespace rage {

struct Vec3 { float x, y, z; };
struct Matrix4x4 { float m[4][4]; };

struct Offsets {
    // sig patterns (hex string, ?? = wildcard byte)
    char sigPedFactory[128];
    char sigPedFactory2[128];
    char sigReplay[128];
    char sigReplay2[128];
    char sigReplay3[128];
    char sigViewMatrix[128];
    char sigViewMatrix2[128];
    char sigViewMatrix3[128];

    // CPed member offsets
    uint32_t pedNav;
    uint32_t navPos;
    uint32_t pedHealth;
    uint32_t pedMaxHealth;
    uint32_t pedArmor;
    uint32_t pedType;

    // CPedFactory
    uint32_t factoryLocal;

    // CReplayInterface → CPedInterface → CPedList
    uint32_t replayPedIface;
    uint32_t pedIfaceList;
    uint32_t listArr;
    uint32_t listCount;

    // ViewMatrix offset within resolved structure
    uint32_t vmOffset;

    // process name substring to match
    char targetHint[64];

    Offsets();
};

bool LoadOffsets(const std::string& path, Offsets& out);
void SaveDefaultOffsets(const std::string& path);

}  // namespace rage
