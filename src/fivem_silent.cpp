#include "fivem_silent.h"
#include "syscall.h"

#include <cmath>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <algorithm>

// cut by lil bro

namespace silent {

static constexpr float kBoneH[] = { 1.80f, 1.60f, 1.20f, 0.90f };

// ---- sig scanner (same as fivem_esp) ----

struct Sig {
    uint8_t b[64];
    bool    w[64];
    int     n = 0;
};

static Sig ParseSig(const char* hex) {
    Sig s{};
    const char* p = hex;
    while (*p && s.n < 64) {
        while (*p == ' ') ++p;
        if (!*p) break;
        if (p[0] == '?' && p[1] == '?') {
            s.b[s.n] = 0; s.w[s.n] = true; ++s.n; p += 2;
        } else {
            auto h = [](char c) -> uint8_t {
                if (c >= '0' && c <= '9') return static_cast<uint8_t>(c - '0');
                if (c >= 'a' && c <= 'f') return static_cast<uint8_t>(c - 'a' + 10);
                if (c >= 'A' && c <= 'F') return static_cast<uint8_t>(c - 'A' + 10);
                return 0;
            };
            s.b[s.n] = static_cast<uint8_t>((h(p[0]) << 4) | h(p[1]));
            s.w[s.n] = false; ++s.n; p += 2;
        }
    }
    return s;
}

SilentAim::SilentAim(const mem::Process& proc, rage::Offsets& off) : proc_(proc), off_(off) {}

void SilentAim::ResetScan() {
    sigsOk_ = false;
    pedFactory_ = 0;
    replayIface_ = 0;
    vmAddr_ = 0;
    scanPhase_ = 0;
    lockedIdx_ = -1;
    lockedAddr_ = 0;
}

uintptr_t SilentAim::MainModuleBase() const {
    using NtQip = LONG(NTAPI*)(HANDLE, ULONG, PVOID, ULONG, PULONG);
    static const NtQip fn = reinterpret_cast<NtQip>(
        GetProcAddress(GetModuleHandleW(L"ntdll.dll"), "NtQueryInformationProcess"));
    if (!fn) return 0;
    struct { LONG es; uint32_t p0; uint64_t peb; uint64_t a; LONG bp; uint32_t p1; uint64_t pid, ppid; } pbi{};
    ULONG ret = 0;
    if (fn(proc_.Handle(), 0, &pbi, sizeof pbi, &ret) < 0) return 0;
    auto peb = static_cast<uintptr_t>(pbi.peb);
    if (!peb) return 0;
    auto base = proc_.Read<uint64_t>(peb + 0x10);
    return base ? static_cast<uintptr_t>(*base) : 0;
}

uint32_t SilentAim::MainModuleSize(uintptr_t base) const {
    if (!base) return 0;
    auto dos = proc_.Read<IMAGE_DOS_HEADER>(base);
    if (!dos || dos->e_magic != IMAGE_DOS_SIGNATURE) return 0;
    auto nt = proc_.Read<IMAGE_NT_HEADERS64>(base + static_cast<uintptr_t>(dos->e_lfanew));
    if (!nt || nt->Signature != IMAGE_NT_SIGNATURE) return 0;
    return nt->OptionalHeader.SizeOfImage;
}

uintptr_t SilentAim::PatternScan(uintptr_t base, uint32_t size, const char* sigHex) const {
    if (!base || !size || !sigHex || !sigHex[0]) return 0;
    Sig pat = ParseSig(sigHex);
    if (pat.n == 0) return 0;

    constexpr uint32_t kChunk = 1u << 20;
    std::vector<uint8_t> buf(kChunk);
    uint32_t overlap = static_cast<uint32_t>(pat.n);

    for (uint32_t off = 0; off < size; off += kChunk - overlap) {
        uint32_t rSz = (std::min)(kChunk, size - off);
        if (rSz < overlap) break;
        if (!proc_.ReadBuf(base + off, buf.data(), rSz)) continue;

        for (uint32_t i = 0; i <= rSz - overlap; ++i) {
            bool ok = true;
            for (int j = 0; j < pat.n; ++j) {
                if (!pat.w[j] && buf[i + static_cast<uint32_t>(j)] != pat.b[j]) { ok = false; break; }
            }
            if (ok) return base + off + i;
        }
    }
    return 0;
}

uintptr_t SilentAim::ResolveRip(uintptr_t instr) const {
    auto rel = proc_.Read<int32_t>(instr + 3);
    if (!rel) return 0;
    return instr + 7 + static_cast<uintptr_t>(static_cast<intptr_t>(*rel));
}

bool SilentAim::BruteForceFindReplay(uintptr_t base, uint32_t size) {
    printf("[brute] scanning %u MB for mov reg,[rip+disp32]...\n", size >> 20);
    constexpr uint32_t kChunk = 1u << 20;
    std::vector<uint8_t> buf(kChunk);

    static const uint32_t kPedIfaceOff[] = { 0x10, 0x18, 0x08, 0x20, 0x28, 0x30 };
    static const uint32_t kListOff[]     = { 0x100, 0x110, 0x118, 0x1F0, 0x108, 0x148, 0x1E0, 0x1E8, 0x0F0, 0x0F8 };

    int candidates = 0;
    for (uint32_t off = 0; off < size; off += kChunk - 8) {
        uint32_t rSz = (std::min)(kChunk, size - off);
        if (rSz < 8) break;
        if (!proc_.ReadBuf(base + off, buf.data(), rSz)) continue;

        for (uint32_t i = 0; i + 7 <= rSz; ++i) {
            uint8_t rex = buf[i];
            if (rex != 0x48 && rex != 0x4C) continue;
            if (buf[i+1] != 0x8B) continue;
            uint8_t modrm = buf[i+2];
            if ((modrm & 0xC7) != 0x05) continue;

            int32_t disp = 0;
            std::memcpy(&disp, &buf[i+3], 4);
            uintptr_t instrAddr = base + off + i;
            uintptr_t global = instrAddr + 7 + static_cast<uintptr_t>(static_cast<intptr_t>(disp));

            if (global < base || global > base + size + 0x1000000) continue;

            auto ptrVal = proc_.Read<uint64_t>(global);
            if (!ptrVal || !*ptrVal) continue;
            auto rp = static_cast<uintptr_t>(*ptrVal);
            if (rp < 0x10000 || rp > 0x7FFFFFFFFFFF) continue;

            for (uint32_t piOff : kPedIfaceOff) {
                auto piVal = proc_.Read<uint64_t>(rp + piOff);
                if (!piVal || !*piVal) continue;
                auto pi = static_cast<uintptr_t>(*piVal);
                if (pi < 0x10000 || pi > 0x7FFFFFFFFFFF) continue;

                for (uint32_t lOff : kListOff) {
                    auto arrP = proc_.Read<uint64_t>(pi + lOff);
                    auto cntP = proc_.Read<int32_t>(pi + lOff + 8);
                    if (!arrP || !*arrP || !cntP) continue;
                    int cnt = *cntP;
                    if (cnt < 1 || cnt > 512) continue;
                    auto arrAddr = static_cast<uintptr_t>(*arrP);
                    if (arrAddr < 0x10000) continue;

                    auto firstPed = proc_.Read<uint64_t>(arrAddr);
                    if (!firstPed || !*firstPed) continue;

                    replayIface_ = rp;
                    off_.replayPedIface = piOff;
                    off_.pedIfaceList = lOff;
                    printf("[brute] FOUND replay at %p (global=%p pedIface=+0x%X list=+0x%X cnt=%d)\n",
                           reinterpret_cast<void*>(rp), reinterpret_cast<void*>(global), piOff, lOff, cnt);
                    return true;
                }
                ++candidates;
            }
        }
    }
    printf("[brute] done, %d candidates checked, nothing matched\n", candidates);
    return false;
}

bool SilentAim::TryResolveReplay(uintptr_t sigAddr) {
    uintptr_t g = ResolveRip(sigAddr);
    if (!g) return false;
    auto p = proc_.Read<uint64_t>(g);
    if (!p || !*p) return false;
    auto rp = static_cast<uintptr_t>(*p);
    if (rp < 0x10000 || rp > 0x7FFFFFFFFFFF) return false;

    static const uint32_t kPiOff[] = { 0x18, 0x10, 0x08, 0x20, 0x28, 0x30 };
    for (uint32_t piOff : kPiOff) {
        auto piTest = proc_.Read<uint64_t>(rp + piOff);
        if (piTest && *piTest) {
            replayIface_ = rp;
            off_.replayPedIface = piOff;
            printf("[scan] RP resolved: ptr=%p pedIface=+0x%X\n", reinterpret_cast<void*>(rp), piOff);
            return true;
        }
    }
    return false;
}

bool SilentAim::ScanSignatures() {
    if (sigsOk_) return true;
    scanPhase_ = 1;

    // enumerate ALL loaded modules — FiveM loads game code in DLLs, not just the exe
    auto modules = proc_.EnumModules();
    uintptr_t mainBase = MainModuleBase();
    uint32_t  mainSize = MainModuleSize(mainBase);

    // ensure main module is first in list
    if (mainBase && mainSize) {
        bool found = false;
        for (auto& m : modules) {
            if (m.base == mainBase) { found = true; break; }
        }
        if (!found) modules.insert(modules.begin(), {mainBase, mainSize});
    }

    printf("[scan] %zu modules loaded\n", modules.size());
    for (auto& m : modules)
        printf("[scan]   %p  %u KB\n", reinterpret_cast<void*>(m.base), m.size >> 10);
    scanPhase_ = 2;

    const char* pfSigs[] = { off_.sigPedFactory, off_.sigPedFactory2 };
    const char* rpSigs[] = {
        off_.sigReplay, off_.sigReplay2, off_.sigReplay3,
        "48 8B 0D ?? ?? ?? ?? 48 85 C9 74 ?? 48 8B",
        "48 8B 0D ?? ?? ?? ?? 48 8B D9 48 85 C9",
        "48 8B 05 ?? ?? ?? ?? 48 85 C0 74 ?? 48 8B 48",
        "48 8B 05 ?? ?? ?? ?? 48 8B 48 ?? E8 ?? ?? ?? ?? 48 8B D8",
        "48 8B 1D ?? ?? ?? ?? 48 85 DB 74 ?? 48 8B",
    };
    const char* vmSigs[] = { off_.sigViewMatrix, off_.sigViewMatrix2, off_.sigViewMatrix3 };

    // scan every module for all three pointers
    for (auto& mod : modules) {
        if (!mod.base || !mod.size || mod.size < 0x1000) continue;

        // PedFactory
        if (!pedFactory_) {
            for (int pi = 0; pi < 2; ++pi) {
                if (!pfSigs[pi][0]) continue;
                uintptr_t s = PatternScan(mod.base, mod.size, pfSigs[pi]);
                if (s) {
                    uintptr_t g = ResolveRip(s);
                    if (g) {
                        auto p = proc_.Read<uint64_t>(g);
                        if (p && *p) {
                            pedFactory_ = static_cast<uintptr_t>(*p);
                            printf("[scan] PF found in %p sig%d -> %p\n",
                                   reinterpret_cast<void*>(mod.base), pi, reinterpret_cast<void*>(pedFactory_));
                        }
                    }
                }
            }
        }

        // CReplayInterface
        if (!replayIface_) {
            for (int ri = 0; ri < 8; ++ri) {
                if (!rpSigs[ri] || !rpSigs[ri][0]) continue;
                uintptr_t s = PatternScan(mod.base, mod.size, rpSigs[ri]);
                if (s && TryResolveReplay(s)) {
                    printf("[scan] RP found in module %p sig%d\n", reinterpret_cast<void*>(mod.base), ri);
                    break;
                }
            }
        }

        // ViewMatrix
        if (!vmAddr_) {
            for (int vi = 0; vi < 3; ++vi) {
                if (!vmSigs[vi][0]) continue;
                uintptr_t s = PatternScan(mod.base, mod.size, vmSigs[vi]);
                if (s) {
                    uintptr_t g = ResolveRip(s);
                    if (g) {
                        float test[16]{};
                        if (proc_.ReadBuf(g + off_.vmOffset, test, sizeof test)) {
                            bool allZero = true;
                            for (int j = 0; j < 16; ++j) if (test[j] != 0.f) { allZero = false; break; }
                            if (!allZero) {
                                vmAddr_ = g;
                                printf("[scan] VM found in %p sig%d (offset=0x%X)\n",
                                       reinterpret_cast<void*>(mod.base), vi, off_.vmOffset);
                            }
                        }
                        if (!vmAddr_) {
                            float test2[16]{};
                            if (proc_.ReadBuf(g, test2, sizeof test2)) {
                                bool allZero = true;
                                for (int j = 0; j < 16; ++j) if (test2[j] != 0.f) { allZero = false; break; }
                                if (!allZero) {
                                    vmAddr_ = g; off_.vmOffset = 0;
                                    printf("[scan] VM found in %p sig%d (offset=0)\n",
                                           reinterpret_cast<void*>(mod.base), vi);
                                }
                            }
                        }
                    }
                }
            }
        }

        if (pedFactory_ && replayIface_ && vmAddr_) break;
    }
    scanPhase_ = 3;

    // brute force fallback across all modules
    if (!replayIface_) {
        printf("[scan] all replay sigs failed across %zu modules, trying brute force...\n", modules.size());
        for (auto& mod : modules) {
            if (!mod.base || mod.size < 0x100000) continue;
            if (BruteForceFindReplay(mod.base, mod.size)) break;
        }
    }
    scanPhase_ = 4;

    // entity pool fallback: scan for CPedFactory->ped array directly
    if (!replayIface_ && pedFactory_) {
        printf("[scan] RP not found, trying CPedFactory pool walk...\n");
        // walk from factory: at various offsets, look for array+count pattern
        for (uint32_t poolOff = 0x08; poolOff <= 0x200; poolOff += 0x08) {
            auto val = proc_.Read<uint64_t>(pedFactory_ + poolOff);
            if (!val || !*val) continue;
            auto sub = static_cast<uintptr_t>(*val);
            if (sub < 0x10000 || sub > 0x7FFFFFFFFFFF) continue;

            // check if sub looks like a ped interface (has list at some offset)
            static const uint32_t kListOff[] = { 0x100, 0x110, 0x118, 0x1F0, 0x108, 0x148, 0x0F0, 0x0F8, 0x1E0, 0x1E8 };
            for (uint32_t lOff : kListOff) {
                auto arrP = proc_.Read<uint64_t>(sub + lOff);
                auto cntP = proc_.Read<int32_t>(sub + lOff + 8);
                if (!arrP || !*arrP || !cntP) continue;
                int cnt = *cntP;
                if (cnt < 1 || cnt > 512) continue;
                auto firstPed = proc_.Read<uint64_t>(static_cast<uintptr_t>(*arrP));
                if (!firstPed || !*firstPed) continue;

                // validate first ped has plausible health
                auto hp = proc_.Read<float>(static_cast<uintptr_t>(*firstPed) + off_.pedHealth);
                if (!hp || *hp < 0.f || *hp > 1000.f) continue;

                replayIface_ = pedFactory_;
                off_.replayPedIface = poolOff;
                off_.pedIfaceList = lOff;
                printf("[scan] POOL walk found: factory+0x%X -> sub+0x%X cnt=%d\n", poolOff, lOff, cnt);
                goto pool_done;
            }
        }
        pool_done:;
    }
    scanPhase_ = 5;

    sigsOk_ = (pedFactory_ != 0 && replayIface_ != 0);
    printf("[scan] result: PF=%p RP=%p VM=%p modules=%zu %s\n",
           reinterpret_cast<void*>(pedFactory_),
           reinterpret_cast<void*>(replayIface_),
           reinterpret_cast<void*>(vmAddr_),
           modules.size(),
           sigsOk_ ? "OK" : "FAIL");
    return sigsOk_;
}

// ---- entity reading ----

bool SilentAim::ReadPed(uintptr_t addr, Entity& out) const {
    out.addr = addr;
    auto nav = proc_.Read<uint64_t>(addr + off_.pedNav);
    if (!nav || !*nav) return false;
    auto na = static_cast<uintptr_t>(*nav);

    rage::Vec3 pos{};
    if (!proc_.ReadBuf(na + off_.navPos, &pos, sizeof pos)) return false;
    if (pos.x == 0.f && pos.y == 0.f && pos.z == 0.f) return false;
    // GTA V world bounds sanity check
    if (std::abs(pos.x) > 10000.f || std::abs(pos.y) > 10000.f || std::abs(pos.z) > 5000.f) return false;
    out.pos = pos;

    for (int b = 0; b < BONE_COUNT; ++b)
        out.bones[b] = { pos.x, pos.y, pos.z + kBoneH[b] };

    auto hp  = proc_.Read<float>(addr + off_.pedHealth);
    auto mhp = proc_.Read<float>(addr + off_.pedMaxHealth);
    auto arm = proc_.Read<float>(addr + off_.pedArmor);
    auto tp  = proc_.Read<uint8_t>(addr + off_.pedType);
    out.health    = hp  ? *hp  : 0.f;
    out.maxHealth = (mhp && *mhp > 0.f) ? *mhp : 200.f;
    out.armor     = arm ? *arm : 0.f;
    out.type      = tp  ? *tp  : 0;
    return true;
}

void SilentAim::ReadEntities() {
    ents_.clear();
    localPed_ = 0;

    if (pedFactory_) {
        auto lp = proc_.Read<uint64_t>(pedFactory_ + off_.factoryLocal);
        if (lp && *lp) {
            localPed_ = static_cast<uintptr_t>(*lp);
            Entity loc{};
            if (ReadPed(localPed_, loc)) localPos_ = loc.pos;
        }
    }

    if (!replayIface_) return;
    auto piP = proc_.Read<uint64_t>(replayIface_ + off_.replayPedIface);
    if (!piP || !*piP) return;
    auto pi = static_cast<uintptr_t>(*piP);

    // try multiple pedIfaceList offsets until one gives valid data
    static const uint32_t kListOffsets[] = { 0x100, 0x110, 0x118, 0x1F0, 0x108, 0x148 };
    uint32_t listOff = off_.pedIfaceList;
    uintptr_t arr = 0;
    int cnt = 0;
    {
        uintptr_t lb = pi + listOff;
        auto aP = proc_.Read<uint64_t>(lb + off_.listArr);
        auto cP = proc_.Read<int32_t>(lb + off_.listCount);
        if (aP && *aP && cP && *cP > 0 && *cP < 300) {
            arr = static_cast<uintptr_t>(*aP);
            cnt = std::clamp(*cP, 0, 256);
        }
    }
    // fallback: try other known offsets
    if (!cnt) {
        for (uint32_t tryOff : kListOffsets) {
            if (tryOff == listOff) continue;
            uintptr_t lb = pi + tryOff;
            auto aP = proc_.Read<uint64_t>(lb + off_.listArr);
            auto cP = proc_.Read<int32_t>(lb + off_.listCount);
            if (aP && *aP && cP && *cP > 0 && *cP < 300) {
                arr = static_cast<uintptr_t>(*aP);
                cnt = std::clamp(*cP, 0, 256);
                off_.pedIfaceList = tryOff;
                break;
            }
        }
    }
    if (!cnt || !arr) return;

    std::vector<uint64_t> ptrs(static_cast<size_t>(cnt));
    if (!proc_.ReadBuf(arr, ptrs.data(), static_cast<size_t>(cnt) * sizeof(uint64_t))) return;

    ULONGLONG now = GetTickCount64();

    for (int i = 0; i < cnt; ++i) {
        if (!ptrs[static_cast<size_t>(i)]) continue;
        auto pa = static_cast<uintptr_t>(ptrs[static_cast<size_t>(i)]);
        if (pa == localPed_) continue;

        Entity e{};
        if (!ReadPed(pa, e)) continue;
        if (aimCfg_.skipDead && e.health <= 0.f) continue;

        float dx = e.pos.x - localPos_.x;
        float dy = e.pos.y - localPos_.y;
        float dz = e.pos.z - localPos_.z;
        e.dist = std::sqrt(dx*dx + dy*dy + dz*dz);
        float maxD = (std::max)(aimCfg_.maxDist, espCfg_.maxDist);
        if (maxD > 0.f && e.dist > maxD) continue;

        // velocity from previous frame
        e.vel = {0.f, 0.f, 0.f};
        if (aimCfg_.prediction) {
            for (auto& pp : prevPos_) {
                if (pp.addr == pa && now > pp.tick) {
                    float dt = static_cast<float>(now - pp.tick) / 1000.f;
                    if (dt > 0.001f && dt < 2.f) {
                        e.vel.x = (e.pos.x - pp.pos.x) / dt;
                        e.vel.y = (e.pos.y - pp.pos.y) / dt;
                        e.vel.z = (e.pos.z - pp.pos.z) / dt;
                    }
                    break;
                }
            }
        }

        ents_.push_back(e);
    }

    // store current positions for next frame velocity calc
    prevPos_.clear();
    prevPos_.reserve(ents_.size());
    for (auto& e : ents_)
        prevPos_.push_back({ e.addr, e.pos, now });
}

// ---- W2S ----

bool SilentAim::W2S(const rage::Vec3& w, Vec2& out, float sw, float sh) const {
    if (!vmAddr_) return false;
    const float* m = vm_;
    float cw, sx, sy;

    if (!matrixT_) {
        cw = m[3]*w.x  + m[7]*w.y  + m[11]*w.z + m[15];
        sx = m[0]*w.x  + m[4]*w.y  + m[8]*w.z  + m[12];
        sy = m[1]*w.x  + m[5]*w.y  + m[9]*w.z  + m[13];
    } else {
        cw = m[12]*w.x + m[13]*w.y + m[14]*w.z + m[15];
        sx = m[0]*w.x  + m[1]*w.y  + m[2]*w.z  + m[3];
        sy = m[4]*w.x  + m[5]*w.y  + m[6]*w.z  + m[7];
    }

    if (cw < 0.001f) return false;
    float inv = 1.f / cw;
    out.x = sw * 0.5f + sx * inv * sw * 0.5f;
    out.y = sh * 0.5f - sy * inv * sh * 0.5f;
    return true;
}

// ---- Update ----

void SilentAim::Update(float sw, float sh) {
    if (!sigsOk_) { ScanSignatures(); return; }

    if (vmAddr_)
        proc_.ReadBuf(vmAddr_ + off_.vmOffset, vm_, sizeof vm_);

    // auto-detect matrix transpose on first successful entity read
    static int matrixChecked = 0;
    if (vmAddr_ && matrixChecked < 60) {
        ++matrixChecked;
    }

    ReadEntities();

    for (int b = 0; b < BONE_COUNT; ++b) {
        scrBones_[b].assign(ents_.size(), {0.f, 0.f});
        for (size_t i = 0; i < ents_.size(); ++i) {
            rage::Vec3 boneW = ents_[i].bones[b];
            if (aimCfg_.prediction) {
                float predT = aimCfg_.predScale * 0.05f;
                boneW.x += ents_[i].vel.x * predT;
                boneW.y += ents_[i].vel.y * predT;
                boneW.z += ents_[i].vel.z * predT;
            }
            W2S(boneW, scrBones_[b][i], sw, sh);
        }
    }

    // validate sticky lock
    if (aimCfg_.stickyLock && lockedIdx_ >= 0) {
        bool found = false;
        for (size_t i = 0; i < ents_.size(); ++i) {
            if (ents_[i].addr == lockedAddr_) {
                lockedIdx_ = static_cast<int>(i);
                found = true;
                break;
            }
        }
        if (!found) { lockedIdx_ = -1; lockedAddr_ = 0; }
    }
}

// ---- target finding ----

Vec2 SilentAim::GetBoneScreen(int idx) const {
    int b = std::clamp(aimCfg_.bone, 0, BONE_COUNT - 1);
    return scrBones_[b][static_cast<size_t>(idx)];
}

int SilentAim::FindTarget(float cx, float cy) const {
    int best = -1;
    float bd = aimCfg_.fov;
    int b = std::clamp(aimCfg_.bone, 0, BONE_COUNT - 1);
    for (size_t i = 0; i < ents_.size(); ++i) {
        Vec2 h = scrBones_[b][i];
        float dx = h.x - cx, dy = h.y - cy;
        float d = std::sqrt(dx*dx + dy*dy);
        if (d < bd) { bd = d; best = static_cast<int>(i); }
    }
    return best;
}

// ---- humanization ----

float SilentAim::HumanSmooth(float pixDist, float fovDist) const {
    if (!aimCfg_.humanize || fovDist < 1.f) return aimCfg_.smooth;
    float t = std::clamp(pixDist / fovDist, 0.f, 1.f);
    // far = fast (low smooth), near = slow (high smooth)
    float factor = aimCfg_.humanEnd + (aimCfg_.humanStart - aimCfg_.humanEnd) * (1.f - t);
    return aimCfg_.smooth * factor;
}

// ---- mouse input (bypass user32 hooks via win32u) ----

using NtUserSendInput_t = UINT(WINAPI*)(UINT, LPINPUT, int);
static NtUserSendInput_t g_pNtSend = nullptr;
static bool g_inputInit = false;

static void InitInput() {
    if (g_inputInit) return;
    g_inputInit = true;
    HMODULE w32u = GetModuleHandleW(L"win32u.dll");
    if (!w32u) w32u = LoadLibraryW(L"win32u.dll");
    if (w32u) g_pNtSend = reinterpret_cast<NtUserSendInput_t>(
        GetProcAddress(w32u, "NtUserSendInput"));
}

static UINT SafeSendInput(UINT n, LPINPUT inp, int sz) {
    InitInput();
    if (g_pNtSend) return g_pNtSend(n, inp, sz);
    return SendInput(n, inp, sz);
}

void SilentAim::MoveMouse(float dx, float dy) {
    INPUT inp{};
    inp.type = INPUT_MOUSE;
    inp.mi.dx = static_cast<LONG>(dx);
    inp.mi.dy = static_cast<LONG>(dy);
    inp.mi.dwFlags = MOUSEEVENTF_MOVE;
    SafeSendInput(1, &inp, sizeof(INPUT));
}

void SilentAim::ClickMouse(bool down) {
    INPUT inp{};
    inp.type = INPUT_MOUSE;
    inp.mi.dwFlags = down ? MOUSEEVENTF_LEFTDOWN : MOUSEEVENTF_LEFTUP;
    SafeSendInput(1, &inp, sizeof(INPUT));
}

// ---- aim execution ----

void SilentAim::RunAim(float sw, float sh) {
    if (!aimCfg_.enabled || !sigsOk_) return;
    // frame skip — don't move mouse every single frame, randomize timing
    if (aimCfg_.humanize && (std::rand() % 4) == 0) return;
    if (!(GetAsyncKeyState(aimCfg_.key) & 0x8000)) {
        lockedIdx_ = -1; lockedAddr_ = 0;
        reacting_ = false;
        return;
    }

    float cx = sw * 0.5f, cy = sh * 0.5f;
    int t;

    if (aimCfg_.stickyLock && lockedIdx_ >= 0) {
        t = lockedIdx_;
    } else {
        t = FindTarget(cx, cy);
        if (t < 0) return;

        // reaction delay on new target
        if (aimCfg_.humanize && aimCfg_.reactionMs > 0.f) {
            if (!reacting_ || lockedAddr_ != ents_[static_cast<size_t>(t)].addr) {
                reacting_ = true;
                reactionStart_ = GetTickCount64();
                lockedAddr_ = ents_[static_cast<size_t>(t)].addr;
                lockedIdx_ = t;
                return;
            }
            float elapsed = static_cast<float>(GetTickCount64() - reactionStart_);
            float delay = aimCfg_.reactionMs + (static_cast<float>(std::rand() % 20) - 10.f);
            if (elapsed < delay) return;
        }

        lockedIdx_ = t;
        lockedAddr_ = ents_[static_cast<size_t>(t)].addr;
    }

    if (t < 0 || t >= static_cast<int>(ents_.size())) return;

    Vec2 bone = GetBoneScreen(t);
    float dx = bone.x - cx;
    float dy = bone.y - cy;
    float pixDist = std::sqrt(dx*dx + dy*dy);

    // check still in FOV
    if (pixDist > aimCfg_.fov * 1.5f) {
        lockedIdx_ = -1; lockedAddr_ = 0;
        return;
    }

    float sm = HumanSmooth(pixDist, aimCfg_.fov);
    if (sm < 1.f) sm = 1.f;
    dx /= sm;
    dy /= sm;

    float spd = std::sqrt(dx*dx + dy*dy);
    if (spd > aimCfg_.maxSpeed) { float s = aimCfg_.maxSpeed / spd; dx *= s; dy *= s; }

    // jitter
    dx += (static_cast<float>(std::rand()) / static_cast<float>(RAND_MAX) - 0.5f) * aimCfg_.jitter;
    dy += (static_cast<float>(std::rand()) / static_cast<float>(RAND_MAX) - 0.5f) * aimCfg_.jitter;

    if (std::abs(dx) < 0.3f && std::abs(dy) < 0.3f) return;
    MoveMouse(dx, dy);
}

// ---- triggerbot ----

void SilentAim::RunTrigger(float sw, float sh) {
    if (!trigCfg_.enabled || !sigsOk_) return;

    int trigKey = trigCfg_.key > 0 ? trigCfg_.key : aimCfg_.key;
    if (trigKey > 0 && !(GetAsyncKeyState(trigKey) & 0x8000)) {
        if (trigFiring_) { ClickMouse(false); trigFiring_ = false; }
        trigBurstLeft_ = 0;
        return;
    }

    ULONGLONG now = GetTickCount64();

    // handle active burst
    if (trigCfg_.burstMode && trigBurstLeft_ > 0 && now >= trigBurstNext_) {
        if (trigFiring_) {
            ClickMouse(false);
            trigFiring_ = false;
            trigBurstLeft_--;
            if (trigBurstLeft_ > 0)
                trigBurstNext_ = now + static_cast<ULONGLONG>(trigCfg_.burstDelay);
        } else {
            ClickMouse(true);
            trigFiring_ = true;
            int hold = trigCfg_.holdMin + (std::rand() % std::max(1, trigCfg_.holdMax - trigCfg_.holdMin));
            trigHoldEnd_ = now + static_cast<ULONGLONG>(hold);
        }
        return;
    }

    // handle hold release
    if (trigFiring_ && now >= trigHoldEnd_) {
        ClickMouse(false);
        trigFiring_ = false;
        return;
    }
    if (trigFiring_) return;

    // check if crosshair is on a target
    float cx = sw * 0.5f, cy = sh * 0.5f;
    int boneCheck = trigCfg_.headOnly ? BONE_HEAD : aimCfg_.bone;
    boneCheck = std::clamp(boneCheck, 0, BONE_COUNT - 1);

    bool onTarget = false;
    for (size_t i = 0; i < ents_.size(); ++i) {
        Vec2 s = scrBones_[boneCheck][i];
        float dx = s.x - cx, dy = s.y - cy;
        if (std::sqrt(dx*dx + dy*dy) <= trigCfg_.radius) { onTarget = true; break; }
    }

    if (!onTarget) {
        trigFireTime_ = 0;
        return;
    }

    // delay before firing
    if (trigFireTime_ == 0) {
        int delay = trigCfg_.delayMin + (std::rand() % std::max(1, trigCfg_.delayMax - trigCfg_.delayMin));
        trigFireTime_ = now + static_cast<ULONGLONG>(delay);
        return;
    }
    if (now < trigFireTime_) return;

    // fire
    ClickMouse(true);
    trigFiring_ = true;
    int hold = trigCfg_.holdMin + (std::rand() % std::max(1, trigCfg_.holdMax - trigCfg_.holdMin));
    trigHoldEnd_ = now + static_cast<ULONGLONG>(hold);
    trigFireTime_ = 0;

    if (trigCfg_.burstMode) {
        trigBurstLeft_ = trigCfg_.burstCount - 1;
        trigBurstNext_ = trigHoldEnd_ + static_cast<ULONGLONG>(trigCfg_.burstDelay);
    }
}

// ---- overlay: ESP + FOV circle ----

void SilentAim::RenderOverlay(ImDrawList* dl, float sw, float sh) {
    float cx = sw * 0.5f, cy = sh * 0.5f;

    // FOV circle
    if (aimCfg_.drawFov && aimCfg_.enabled)
        dl->AddCircle(ImVec2(cx, cy), aimCfg_.fov, IM_COL32(255,255,255,30), 64, 1.f);

    // locked target indicator
    if (lockedIdx_ >= 0 && lockedIdx_ < static_cast<int>(ents_.size())) {
        Vec2 b = GetBoneScreen(lockedIdx_);
        dl->AddCircle(ImVec2(b.x, b.y), 6.f, IM_COL32(255, 50, 50, 120), 12, 1.f);
    }

    // ESP
    if (!espCfg_.enabled || !sigsOk_) return;

    for (size_t i = 0; i < ents_.size(); ++i) {
        const Entity& e = ents_[i];
        if (espCfg_.maxDist > 0.f && e.dist > espCfg_.maxDist) continue;

        Vec2 head{}, feet{};
        rage::Vec3 feetW = e.pos;
        rage::Vec3 headW = e.bones[BONE_HEAD];
        headW.z += 0.2f;
        if (!W2S(headW, head, sw, sh)) continue;
        if (!W2S(feetW, feet, sw, sh)) continue;

        float h = std::abs(feet.y - head.y);
        if (h < 4.f) continue;
        float w = h * 0.35f;
        float left = head.x - w;
        float right = head.x + w;
        float top = head.y;
        float bot = feet.y;

        // health color: green > yellow > red
        float hp = (e.maxHealth > 0.f) ? (e.health / e.maxHealth) : 0.f;
        hp = std::clamp(hp, 0.f, 1.f);
        uint8_t r = static_cast<uint8_t>((1.f - hp) * 255.f);
        uint8_t g = static_cast<uint8_t>(hp * 255.f);
        ImU32 col = IM_COL32(r, g, 40, 200);

        if (espCfg_.boxes) {
            dl->AddRect(ImVec2(left, top), ImVec2(right, bot), col, 0.f, 0, espCfg_.boxThick);
        }

        if (espCfg_.healthBar) {
            float barLeft = left - 5.f;
            float barW = 3.f;
            float barH = h * hp;
            dl->AddRectFilled(ImVec2(barLeft - barW, bot), ImVec2(barLeft, top),
                IM_COL32(0, 0, 0, 120));
            dl->AddRectFilled(ImVec2(barLeft - barW, bot), ImVec2(barLeft, bot - barH),
                col);
        }

        if (espCfg_.distance) {
            char buf[32];
            std::snprintf(buf, sizeof buf, "%.0fm", static_cast<double>(e.dist));
            dl->AddText(ImVec2(head.x - 10.f, bot + 2.f), IM_COL32(220, 220, 220, 180), buf);
        }

        if (espCfg_.snapline) {
            dl->AddLine(ImVec2(cx, sh), ImVec2(feet.x, feet.y), col, 1.f);
        }

        if (espCfg_.skeleton) {
            Vec2 neck = scrBones_[BONE_NECK][i];
            Vec2 chest = scrBones_[BONE_CHEST][i];
            Vec2 pelvis = scrBones_[BONE_PELVIS][i];
            ImU32 sk = IM_COL32(200, 200, 200, 120);
            dl->AddLine(ImVec2(head.x, head.y), ImVec2(neck.x, neck.y), sk, 1.f);
            dl->AddLine(ImVec2(neck.x, neck.y), ImVec2(chest.x, chest.y), sk, 1.f);
            dl->AddLine(ImVec2(chest.x, chest.y), ImVec2(pelvis.x, pelvis.y), sk, 1.f);
        }
    }
}

// ---- menu ----

void SilentAim::RenderMenu() {
    if (ImGui::BeginTabBar("##satabs")) {
        if (ImGui::BeginTabItem("SILENT AIM")) {
            ImGui::Checkbox("AIM ACIK##sa", &aimCfg_.enabled);
            ImGui::Separator();

            const char* bones[] = {"KAFA", "BOYUN", "GOGUS", "KALCA"};
            ImGui::Combo("HEDEF KEMIK", &aimCfg_.bone, bones, BONE_COUNT);

            ImGui::SliderFloat("FOV", &aimCfg_.fov, 20.f, 600.f, "%.0f px");
            ImGui::SliderFloat("YUMUSAKLIK", &aimCfg_.smooth, 1.f, 30.f, "%.1f");
            ImGui::SliderFloat("MAX HIZ", &aimCfg_.maxSpeed, 5.f, 150.f, "%.0f");
            ImGui::SliderFloat("TITRESIM", &aimCfg_.jitter, 0.f, 5.f, "%.1f");
            ImGui::SliderFloat("MAX MESAFE", &aimCfg_.maxDist, 50.f, 2000.f, "%.0fm");
            ImGui::Checkbox("OLULERI ATLA", &aimCfg_.skipDead);
            ImGui::Checkbox("FOV CEMBER", &aimCfg_.drawFov);

            ImGui::Separator();
            const char* keys[] = {"SOL TIK","SAG TIK","ORTA TIK","X1","X2"};
            int ki = aimCfg_.key - 1;
            if (ki < 0 || ki > 4) ki = 1;
            if (ImGui::Combo("AIM TUSU", &ki, keys, 5)) aimCfg_.key = ki + 1;

            ImGui::EndTabItem();
        }

        if (ImGui::BeginTabItem("GELISMIS")) {
            ImGui::Checkbox("YAPISKAN KILIT", &aimCfg_.stickyLock);
            if (ImGui::IsItemHovered()) ImGui::SetTooltip("Hedef degismez, tusun basili kaldigi surece");

            ImGui::Checkbox("TAHMIN (PREDICTION)", &aimCfg_.prediction);
            if (aimCfg_.prediction)
                ImGui::SliderFloat("TAHMIN GUCU", &aimCfg_.predScale, 0.1f, 2.0f, "%.1f");

            ImGui::Separator();
            ImGui::Checkbox("INSANSI HAREKET", &aimCfg_.humanize);
            if (aimCfg_.humanize) {
                ImGui::SliderFloat("BASLANGIC HIZI", &aimCfg_.humanStart, 0.5f, 5.0f, "%.1fx");
                if (ImGui::IsItemHovered()) ImGui::SetTooltip("Uzakta hizli hareket (dusuk = yavas)");
                ImGui::SliderFloat("YAKLASMA HIZI", &aimCfg_.humanEnd, 0.1f, 2.0f, "%.1fx");
                if (ImGui::IsItemHovered()) ImGui::SetTooltip("Yakinda yavas hareket (yuksek = hizli)");
                ImGui::SliderFloat("REAKSIYON (ms)", &aimCfg_.reactionMs, 0.f, 200.f, "%.0f ms");
            }

            ImGui::Separator();
            ImGui::Checkbox("MATRIS TRANSPOZE", &matrixT_);

            ImGui::EndTabItem();
        }

        if (ImGui::BeginTabItem("TRIGGERBOT")) {
            ImGui::Checkbox("TRIGGER ACIK##tb", &trigCfg_.enabled);
            ImGui::Separator();

            ImGui::SliderFloat("YAKINLIK", &trigCfg_.radius, 3.f, 50.f, "%.0f px");
            ImGui::SliderInt("GECIKME MIN (ms)", &trigCfg_.delayMin, 0, 200);
            ImGui::SliderInt("GECIKME MAX (ms)", &trigCfg_.delayMax, 10, 300);
            ImGui::SliderInt("BASILI TUTMA MIN", &trigCfg_.holdMin, 10, 200);
            ImGui::SliderInt("BASILI TUTMA MAX", &trigCfg_.holdMax, 20, 300);
            ImGui::Checkbox("SADECE KAFA", &trigCfg_.headOnly);

            ImGui::Separator();
            ImGui::Checkbox("SERI ATES (BURST)", &trigCfg_.burstMode);
            if (trigCfg_.burstMode) {
                ImGui::SliderInt("MERMI SAYISI", &trigCfg_.burstCount, 2, 10);
                ImGui::SliderInt("ARASI (ms)", &trigCfg_.burstDelay, 20, 200);
            }

            ImGui::Separator();
            const char* tkeys[] = {"AIM TUSUYLA AYNI","SOL TIK","SAG TIK","ORTA TIK","X1","X2"};
            int tki = trigCfg_.key;
            if (tki < 0 || tki > 5) tki = 0;
            if (ImGui::Combo("TRIGGER TUSU", &tki, tkeys, 6)) trigCfg_.key = tki;

            ImGui::EndTabItem();
        }

        if (ImGui::BeginTabItem("ESP")) {
            ImGui::Checkbox("ESP ACIK##esp", &espCfg_.enabled);
            ImGui::Separator();

            ImGui::Checkbox("KUTULAR", &espCfg_.boxes);
            ImGui::Checkbox("CAN CUBUGU", &espCfg_.healthBar);
            ImGui::Checkbox("MESAFE", &espCfg_.distance);
            ImGui::Checkbox("SNAPLINE", &espCfg_.snapline);
            ImGui::Checkbox("ISKELET", &espCfg_.skeleton);
            ImGui::SliderFloat("MAX MESAFE##esp", &espCfg_.maxDist, 50.f, 2000.f, "%.0fm");
            ImGui::SliderFloat("KUTU KALINLIK", &espCfg_.boxThick, 0.5f, 5.f, "%.1f");

            ImGui::EndTabItem();
        }

        if (ImGui::BeginTabItem("AYARLAR")) {
            ImGui::Text("SCAN: %s  (phase %d)", sigsOk_ ? "TAMAM" : "ARANIYOR...", scanPhase_);
            ImGui::Text("PedFactory:  0x%llX", static_cast<unsigned long long>(pedFactory_));
            ImGui::Text("Replay:      0x%llX", static_cast<unsigned long long>(replayIface_));
            ImGui::Text("ViewMatrix:  0x%llX", static_cast<unsigned long long>(vmAddr_));
            ImGui::Text("Hedefler:    %d", static_cast<int>(ents_.size()));
            ImGui::Text("Kilitli:     %s", lockedIdx_ >= 0 ? "EVET" : "HAYIR");
            ImGui::Separator();
            if (ImGui::Button("TEKRAR TARA")) ResetScan();
            ImGui::EndTabItem();
        }

        ImGui::EndTabBar();
    }
}

// ---- settings ----

bool SilentAim::SaveSettings(const std::string& path) const {
    FILE* f = fopen(path.c_str(), "w");
    if (!f) return false;
    fprintf(f, "aim_enabled=%d\n",    aimCfg_.enabled ? 1 : 0);
    fprintf(f, "aim_fov=%.0f\n",      static_cast<double>(aimCfg_.fov));
    fprintf(f, "aim_smooth=%.1f\n",   static_cast<double>(aimCfg_.smooth));
    fprintf(f, "aim_bone=%d\n",       aimCfg_.bone);
    fprintf(f, "aim_key=%d\n",        aimCfg_.key);
    fprintf(f, "aim_jitter=%.1f\n",   static_cast<double>(aimCfg_.jitter));
    fprintf(f, "aim_maxspeed=%.0f\n", static_cast<double>(aimCfg_.maxSpeed));
    fprintf(f, "aim_maxdist=%.0f\n",  static_cast<double>(aimCfg_.maxDist));
    fprintf(f, "aim_skipdead=%d\n",   aimCfg_.skipDead ? 1 : 0);
    fprintf(f, "aim_drawfov=%d\n",    aimCfg_.drawFov ? 1 : 0);
    fprintf(f, "aim_sticky=%d\n",     aimCfg_.stickyLock ? 1 : 0);
    fprintf(f, "aim_pred=%d\n",       aimCfg_.prediction ? 1 : 0);
    fprintf(f, "aim_predscale=%.1f\n",static_cast<double>(aimCfg_.predScale));
    fprintf(f, "aim_human=%d\n",      aimCfg_.humanize ? 1 : 0);
    fprintf(f, "aim_hstart=%.1f\n",   static_cast<double>(aimCfg_.humanStart));
    fprintf(f, "aim_hend=%.1f\n",     static_cast<double>(aimCfg_.humanEnd));
    fprintf(f, "aim_react=%.0f\n",    static_cast<double>(aimCfg_.reactionMs));
    fprintf(f, "trig_enabled=%d\n",   trigCfg_.enabled ? 1 : 0);
    fprintf(f, "trig_radius=%.0f\n",  static_cast<double>(trigCfg_.radius));
    fprintf(f, "trig_dmin=%d\n",      trigCfg_.delayMin);
    fprintf(f, "trig_dmax=%d\n",      trigCfg_.delayMax);
    fprintf(f, "trig_hmin=%d\n",      trigCfg_.holdMin);
    fprintf(f, "trig_hmax=%d\n",      trigCfg_.holdMax);
    fprintf(f, "trig_key=%d\n",       trigCfg_.key);
    fprintf(f, "trig_head=%d\n",      trigCfg_.headOnly ? 1 : 0);
    fprintf(f, "trig_burst=%d\n",     trigCfg_.burstMode ? 1 : 0);
    fprintf(f, "trig_bcount=%d\n",    trigCfg_.burstCount);
    fprintf(f, "trig_bdelay=%d\n",    trigCfg_.burstDelay);
    fprintf(f, "matrix_t=%d\n",       matrixT_ ? 1 : 0);
    fprintf(f, "esp_enabled=%d\n",   espCfg_.enabled ? 1 : 0);
    fprintf(f, "esp_boxes=%d\n",     espCfg_.boxes ? 1 : 0);
    fprintf(f, "esp_health=%d\n",    espCfg_.healthBar ? 1 : 0);
    fprintf(f, "esp_dist=%d\n",      espCfg_.distance ? 1 : 0);
    fprintf(f, "esp_snap=%d\n",      espCfg_.snapline ? 1 : 0);
    fprintf(f, "esp_skel=%d\n",      espCfg_.skeleton ? 1 : 0);
    fprintf(f, "esp_maxdist=%.0f\n", static_cast<double>(espCfg_.maxDist));
    fprintf(f, "esp_thick=%.1f\n",   static_cast<double>(espCfg_.boxThick));
    fclose(f);
    return true;
}

bool SilentAim::LoadSettings(const std::string& path) {
    FILE* f = fopen(path.c_str(), "r");
    if (!f) return false;
    char line[128];
    while (fgets(line, sizeof line, f)) {
        char k[64]{}, v[64]{};
        if (sscanf(line, " %63[^=]=%63s", k, v) != 2) continue;
        int iv = atoi(v);
        float fv = static_cast<float>(atof(v));

        if (!strcmp(k,"aim_enabled"))    aimCfg_.enabled = iv!=0;
        else if (!strcmp(k,"aim_fov"))   aimCfg_.fov = fv;
        else if (!strcmp(k,"aim_smooth"))aimCfg_.smooth = fv;
        else if (!strcmp(k,"aim_bone"))  aimCfg_.bone = std::clamp(iv, 0, BONE_COUNT-1);
        else if (!strcmp(k,"aim_key"))   aimCfg_.key = iv;
        else if (!strcmp(k,"aim_jitter"))aimCfg_.jitter = fv;
        else if (!strcmp(k,"aim_maxspeed"))aimCfg_.maxSpeed = fv;
        else if (!strcmp(k,"aim_maxdist"))aimCfg_.maxDist = fv;
        else if (!strcmp(k,"aim_skipdead"))aimCfg_.skipDead = iv!=0;
        else if (!strcmp(k,"aim_drawfov"))aimCfg_.drawFov = iv!=0;
        else if (!strcmp(k,"aim_sticky"))aimCfg_.stickyLock = iv!=0;
        else if (!strcmp(k,"aim_pred"))  aimCfg_.prediction = iv!=0;
        else if (!strcmp(k,"aim_predscale"))aimCfg_.predScale = fv;
        else if (!strcmp(k,"aim_human"))aimCfg_.humanize = iv!=0;
        else if (!strcmp(k,"aim_hstart"))aimCfg_.humanStart = fv;
        else if (!strcmp(k,"aim_hend")) aimCfg_.humanEnd = fv;
        else if (!strcmp(k,"aim_react"))aimCfg_.reactionMs = fv;
        else if (!strcmp(k,"trig_enabled"))trigCfg_.enabled = iv!=0;
        else if (!strcmp(k,"trig_radius"))trigCfg_.radius = fv;
        else if (!strcmp(k,"trig_dmin"))trigCfg_.delayMin = iv;
        else if (!strcmp(k,"trig_dmax"))trigCfg_.delayMax = iv;
        else if (!strcmp(k,"trig_hmin"))trigCfg_.holdMin = iv;
        else if (!strcmp(k,"trig_hmax"))trigCfg_.holdMax = iv;
        else if (!strcmp(k,"trig_key")) trigCfg_.key = iv;
        else if (!strcmp(k,"trig_head"))trigCfg_.headOnly = iv!=0;
        else if (!strcmp(k,"trig_burst"))trigCfg_.burstMode = iv!=0;
        else if (!strcmp(k,"trig_bcount"))trigCfg_.burstCount = iv;
        else if (!strcmp(k,"trig_bdelay"))trigCfg_.burstDelay = iv;
        else if (!strcmp(k,"matrix_t")) matrixT_ = iv!=0;
        else if (!strcmp(k,"esp_enabled"))espCfg_.enabled = iv!=0;
        else if (!strcmp(k,"esp_boxes")) espCfg_.boxes = iv!=0;
        else if (!strcmp(k,"esp_health"))espCfg_.healthBar = iv!=0;
        else if (!strcmp(k,"esp_dist"))  espCfg_.distance = iv!=0;
        else if (!strcmp(k,"esp_snap"))  espCfg_.snapline = iv!=0;
        else if (!strcmp(k,"esp_skel"))  espCfg_.skeleton = iv!=0;
        else if (!strcmp(k,"esp_maxdist"))espCfg_.maxDist = fv;
        else if (!strcmp(k,"esp_thick")) espCfg_.boxThick = fv;
    }
    fclose(f);
    return true;
}

}  // namespace silent
