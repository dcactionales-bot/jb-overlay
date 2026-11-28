#pragma once
// fivem_silent.h — FiveM silent aim (external, no ESP, advanced menu)
// cut by lil bro

#include "memory.h"
#include "fivem_rage.h"
#include "imgui.h"
#include <cstdint>
#include <string>
#include <vector>

namespace silent {

struct Vec2 { float x, y; };

struct Entity {
    uintptr_t addr = 0;
    rage::Vec3 pos{};
    rage::Vec3 bones[4]{};   // head, neck, chest, pelvis
    float health    = 0.f;
    float maxHealth = 0.f;
    float armor     = 0.f;
    uint8_t type    = 0;
    bool isLocal    = false;
    float dist      = 0.f;
    rage::Vec3 vel{};         // velocity for prediction
};

enum Bone : int { BONE_HEAD = 0, BONE_NECK, BONE_CHEST, BONE_PELVIS, BONE_COUNT };

struct AimConfig {
    bool  enabled     = true;
    float fov         = 120.f;
    float smooth      = 6.f;
    int   bone        = BONE_HEAD;
    int   key         = 2;        // VK_RBUTTON
    float jitter      = 1.2f;
    float maxSpeed    = 50.f;
    float maxDist     = 500.f;
    bool  skipDead    = true;
    bool  drawFov     = false;     // minimal visual
    bool  stickyLock  = true;
    bool  prediction  = true;
    float predScale   = 0.5f;
    bool  humanize    = true;
    float humanStart  = 2.0f;     // fast start multiplier
    float humanEnd    = 0.3f;     // slow approach multiplier
    float reactionMs  = 40.f;     // simulated reaction time
    bool  rcs         = false;    // recoil compensation stub
    float rcsStrength = 0.5f;
};

struct TriggerConfig {
    bool  enabled    = false;
    float radius     = 15.f;      // px radius
    int   delayMin   = 30;        // ms
    int   delayMax   = 80;        // ms
    int   holdMin    = 40;        // ms
    int   holdMax    = 120;       // ms
    int   key        = 0;         // 0=auto (aim key), else separate key
    bool  headOnly   = true;
    bool  burstMode  = false;
    int   burstCount = 3;
    int   burstDelay = 60;        // ms between burst shots
};

class SilentAim {
public:
    SilentAim(const mem::Process& proc, rage::Offsets& off);

    void Update(float screenW, float screenH);
    void RunAim(float screenW, float screenH);
    void RunTrigger(float screenW, float screenH);
    void RenderOverlay(ImDrawList* dl, float screenW, float screenH);
    void RenderMenu();

    uintptr_t PedFactory()     const { return pedFactory_; }
    uintptr_t ReplayIface()    const { return replayIface_; }
    uintptr_t ViewMatrixAddr() const { return vmAddr_; }
    int       EntityCount()    const { return static_cast<int>(ents_.size()); }
    int       ScanPhase()      const { return scanPhase_; }
    bool      SigsFound()      const { return sigsOk_; }
    int       LockedTarget()   const { return lockedIdx_; }

    void ResetScan();

    bool SaveSettings(const std::string& path) const;
    bool LoadSettings(const std::string& path);

    AimConfig     aimCfg_;
    TriggerConfig trigCfg_;

private:
    bool      ScanSignatures();
    uintptr_t MainModuleBase() const;
    uint32_t  MainModuleSize(uintptr_t base) const;
    uintptr_t PatternScan(uintptr_t base, uint32_t size, const char* sig) const;
    uintptr_t ResolveRip(uintptr_t instr) const;

    void ReadEntities();
    bool ReadPed(uintptr_t addr, Entity& out) const;
    bool W2S(const rage::Vec3& w, Vec2& out, float sw, float sh) const;

    int  FindTarget(float cx, float cy) const;
    Vec2 GetBoneScreen(int idx) const;
    static void MoveMouse(float dx, float dy);
    static void ClickMouse(bool down);

    float HumanSmooth(float dist, float maxDist) const;

    const mem::Process& proc_;
    rage::Offsets&      off_;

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
    std::vector<Vec2>   scrBones_[BONE_COUNT];

    int       lockedIdx_     = -1;
    uintptr_t lockedAddr_    = 0;
    ULONGLONG reactionStart_ = 0;
    bool      reacting_      = false;

    // triggerbot state
    bool      trigFiring_    = false;
    ULONGLONG trigFireTime_  = 0;
    ULONGLONG trigHoldEnd_   = 0;
    int       trigBurstLeft_ = 0;
    ULONGLONG trigBurstNext_ = 0;

    // previous positions for velocity calc
    struct PrevPos { uintptr_t addr; rage::Vec3 pos; ULONGLONG tick; };
    std::vector<PrevPos> prevPos_;
};

}  // namespace silent
