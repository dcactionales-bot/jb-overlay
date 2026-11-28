#pragma once
// fivem_esp.h — FiveM ESP + smooth aim (external, read-only)

#include "memory.h"
#include "fivem_rage.h"
#include "imgui.h"
#include <cstdint>
#include <string>
#include <vector>

namespace fivem {

struct Vec2 { float x, y; };

struct Entity {
    uintptr_t addr = 0;
    rage::Vec3 pos{};
    rage::Vec3 head{};
    float health    = 0.f;
    float maxHealth = 0.f;
    float armor     = 0.f;
    uint8_t type    = 0;
    bool isLocal    = false;
    float dist      = 0.f;
};

struct EspConfig {
    bool   enabled   = true;
    int    boxStyle  = 1;      // 0=off 1=full 2=corner
    bool   healthBar = true;
    bool   distance  = true;
    bool   snapline  = false;
    bool   headDot   = true;
    bool   armorBar  = false;
    bool   skipDead  = true;
    float  maxDist   = 500.f;
    float  boxThick  = 1.5f;
    ImVec4 color     = {1.f, 0.3f, 0.3f, 1.f};
};

struct AimConfig {
    bool  enabled  = false;
    float fov      = 120.f;
    float smooth   = 8.f;
    int   key      = 2;       // VK_RBUTTON
    bool  drawFov  = true;
    float jitter   = 1.5f;
    float maxSpeed = 40.f;
};

class Esp {
public:
    Esp(const mem::Process& proc, rage::Offsets& off);

    void Update(float screenW, float screenH);
    void Render(ImDrawList* dl, float screenW, float screenH);
    void RenderAim(float screenW, float screenH);
    void RenderMenu();

    uintptr_t PedFactory()     const { return pedFactory_; }
    uintptr_t ReplayIface()    const { return replayIface_; }
    uintptr_t ViewMatrixAddr() const { return vmAddr_; }
    int       EntityCount()    const { return static_cast<int>(ents_.size()); }
    int       ScanPhase()      const { return scanPhase_; }
    bool      SigsFound()      const { return sigsOk_; }

    void ResetScan();

    bool SaveSettings(const std::string& path) const;
    bool LoadSettings(const std::string& path);

private:
    bool      ScanSignatures();
    uintptr_t MainModuleBase() const;
    uint32_t  MainModuleSize(uintptr_t base) const;
    uintptr_t PatternScan(uintptr_t base, uint32_t size, const char* sig) const;
    uintptr_t ResolveRip(uintptr_t instr) const;

    void ReadEntities();
    bool ReadPed(uintptr_t addr, Entity& out) const;
    bool W2S(const rage::Vec3& w, Vec2& out, float sw, float sh) const;

    void DrawBox(ImDrawList* dl, float x, float y, float w, float h, ImU32 c) const;
    void DrawCornerBox(ImDrawList* dl, float x, float y, float w, float h, ImU32 c) const;
    void DrawHealthBar(ImDrawList* dl, float x, float y, float h, float frac) const;

    int  FindTarget(float cx, float cy) const;
    static void MoveMouse(float dx, float dy);

    const mem::Process& proc_;
    rage::Offsets&      off_;

    EspConfig espCfg_;
    AimConfig aimCfg_;

    uintptr_t pedFactory_  = 0;
    uintptr_t replayIface_ = 0;
    uintptr_t vmAddr_      = 0;
    int       scanPhase_   = 0;
    bool      sigsOk_      = false;
    bool      matrixT_     = false;

    float      vm_[16]{};
    rage::Vec3 localPos_{};
    uintptr_t  localPed_ = 0;

    std::vector<Entity> ents_;
    std::vector<Vec2>   scrFeet_;
    std::vector<Vec2>   scrHead_;
};

}  // namespace fivem
