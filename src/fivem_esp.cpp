#include "fivem_esp.h"
#include "syscall.h"

#include <cmath>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <algorithm>

namespace fivem {

constexpr float kHeadH    = 1.8f;
constexpr float kBoxRatio = 0.4f;

Esp::Esp(const mem::Process& proc, rage::Offsets& off) : proc_(proc), off_(off) {}

void Esp::ResetScan() {
    sigsOk_ = false;
    pedFactory_ = 0;
    replayIface_ = 0;
    vmAddr_ = 0;
    scanPhase_ = 0;
}

// ---- sig scanner ----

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

uintptr_t Esp::MainModuleBase() const {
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

uint32_t Esp::MainModuleSize(uintptr_t base) const {
    if (!base) return 0;
    auto dos = proc_.Read<IMAGE_DOS_HEADER>(base);
    if (!dos || dos->e_magic != IMAGE_DOS_SIGNATURE) return 0;
    auto nt = proc_.Read<IMAGE_NT_HEADERS64>(base + static_cast<uintptr_t>(dos->e_lfanew));
    if (!nt || nt->Signature != IMAGE_NT_SIGNATURE) return 0;
    return nt->OptionalHeader.SizeOfImage;
}

uintptr_t Esp::PatternScan(uintptr_t base, uint32_t size, const char* sigHex) const {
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

uintptr_t Esp::ResolveRip(uintptr_t instr) const {
    auto rel = proc_.Read<int32_t>(instr + 3);
    if (!rel) return 0;
    return instr + 7 + static_cast<uintptr_t>(static_cast<intptr_t>(*rel));
}

bool Esp::ScanSignatures() {
    if (sigsOk_) return true;
    scanPhase_ = 1;

    uintptr_t base = MainModuleBase();
    uint32_t  size = MainModuleSize(base);
    if (!base || !size) return false;
    scanPhase_ = 2;

    uintptr_t s1 = PatternScan(base, size, off_.sigPedFactory);
    if (s1) {
        uintptr_t g = ResolveRip(s1);
        if (g) { auto p = proc_.Read<uint64_t>(g); if (p && *p) pedFactory_ = static_cast<uintptr_t>(*p); }
    }
    scanPhase_ = 3;

    uintptr_t s2 = PatternScan(base, size, off_.sigReplay);
    if (s2) {
        uintptr_t g = ResolveRip(s2);
        if (g) { auto p = proc_.Read<uint64_t>(g); if (p && *p) replayIface_ = static_cast<uintptr_t>(*p); }
    }
    scanPhase_ = 4;

    uintptr_t s3 = PatternScan(base, size, off_.sigViewMatrix);
    if (s3) {
        uintptr_t g = ResolveRip(s3);
        if (g) vmAddr_ = g;
    }
    scanPhase_ = 5;

    sigsOk_ = (pedFactory_ != 0 && replayIface_ != 0);
    return sigsOk_;
}

// ---- entity reading ----

bool Esp::ReadPed(uintptr_t addr, Entity& out) const {
    out.addr = addr;
    auto nav = proc_.Read<uint64_t>(addr + off_.pedNav);
    if (!nav || !*nav) return false;
    auto na = static_cast<uintptr_t>(*nav);

    rage::Vec3 pos{};
    if (!proc_.ReadBuf(na + off_.navPos, &pos, sizeof pos)) return false;
    if (pos.x == 0.f && pos.y == 0.f && pos.z == 0.f) return false;
    out.pos  = pos;
    out.head = {pos.x, pos.y, pos.z + kHeadH};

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

void Esp::ReadEntities() {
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

    uintptr_t lb = pi + off_.pedIfaceList;
    auto aP = proc_.Read<uint64_t>(lb + off_.listArr);
    auto cP = proc_.Read<int32_t>(lb + off_.listCount);
    if (!aP || !*aP || !cP) return;

    auto arr = static_cast<uintptr_t>(*aP);
    int cnt = std::clamp(*cP, 0, 256);
    if (!cnt) return;

    std::vector<uint64_t> ptrs(static_cast<size_t>(cnt));
    if (!proc_.ReadBuf(arr, ptrs.data(), static_cast<size_t>(cnt) * sizeof(uint64_t))) return;

    for (int i = 0; i < cnt; ++i) {
        if (!ptrs[static_cast<size_t>(i)]) continue;
        auto pa = static_cast<uintptr_t>(ptrs[static_cast<size_t>(i)]);
        if (pa == localPed_) continue;

        Entity e{};
        if (!ReadPed(pa, e)) continue;
        if (espCfg_.skipDead && e.health <= 0.f) continue;

        float dx = e.pos.x - localPos_.x;
        float dy = e.pos.y - localPos_.y;
        float dz = e.pos.z - localPos_.z;
        e.dist = std::sqrt(dx*dx + dy*dy + dz*dz);
        if (espCfg_.maxDist > 0.f && e.dist > espCfg_.maxDist) continue;

        ents_.push_back(e);
    }
}

// ---- W2S ----

bool Esp::W2S(const rage::Vec3& w, Vec2& out, float sw, float sh) const {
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

void Esp::Update(float sw, float sh) {
    if (!sigsOk_) { ScanSignatures(); return; }

    if (vmAddr_)
        proc_.ReadBuf(vmAddr_ + off_.vmOffset, vm_, sizeof vm_);

    ReadEntities();

    scrFeet_.assign(ents_.size(), {0.f, 0.f});
    scrHead_.assign(ents_.size(), {0.f, 0.f});
    for (size_t i = 0; i < ents_.size(); ++i) {
        W2S(ents_[i].pos,  scrFeet_[i], sw, sh);
        W2S(ents_[i].head, scrHead_[i], sw, sh);
    }
}

// ---- rendering ----

void Esp::DrawBox(ImDrawList* dl, float x, float y, float w, float h, ImU32 c) const {
    float t = espCfg_.boxThick;
    dl->AddRect(ImVec2(x-1,y-1), ImVec2(x+w+1,y+h+1), IM_COL32(0,0,0,180), 0.f, 0, t);
    dl->AddRect(ImVec2(x,y), ImVec2(x+w,y+h), c, 0.f, 0, t);
}

void Esp::DrawCornerBox(ImDrawList* dl, float x, float y, float w, float h, ImU32 c) const {
    float t = espCfg_.boxThick;
    float cw = w*0.25f, ch = h*0.25f;
    dl->AddLine(ImVec2(x,y),     ImVec2(x+cw,y),   c, t);
    dl->AddLine(ImVec2(x,y),     ImVec2(x,y+ch),   c, t);
    dl->AddLine(ImVec2(x+w,y),   ImVec2(x+w-cw,y), c, t);
    dl->AddLine(ImVec2(x+w,y),   ImVec2(x+w,y+ch), c, t);
    dl->AddLine(ImVec2(x,y+h),   ImVec2(x+cw,y+h), c, t);
    dl->AddLine(ImVec2(x,y+h),   ImVec2(x,y+h-ch), c, t);
    dl->AddLine(ImVec2(x+w,y+h), ImVec2(x+w-cw,y+h), c, t);
    dl->AddLine(ImVec2(x+w,y+h), ImVec2(x+w,y+h-ch), c, t);
}

void Esp::DrawHealthBar(ImDrawList* dl, float x, float y, float h, float frac) const {
    float bw = 3.f, bx = x - bw - 3.f;
    dl->AddRectFilled(ImVec2(bx,y), ImVec2(bx+bw,y+h), IM_COL32(0,0,0,180));
    float fh = h * std::clamp(frac, 0.f, 1.f);
    auto r = static_cast<uint8_t>((1.f-frac)*255);
    auto g = static_cast<uint8_t>(frac*255);
    dl->AddRectFilled(ImVec2(bx,y+h-fh), ImVec2(bx+bw,y+h), IM_COL32(r,g,0,255));
}

void Esp::Render(ImDrawList* dl, float sw, float sh) {
    (void)sw; (void)sh;
    if (!espCfg_.enabled || !sigsOk_) return;
    ImU32 col = ImGui::ColorConvertFloat4ToU32(espCfg_.color);

    for (size_t i = 0; i < ents_.size(); ++i) {
        Vec2 ft = scrFeet_[i], hd = scrHead_[i];
        float bh = std::abs(ft.y - hd.y);
        if (bh < 5.f) continue;
        float bw = bh * kBoxRatio;
        float bx = hd.x - bw*0.5f, by = hd.y;

        if (espCfg_.boxStyle == 1)      DrawBox(dl, bx, by, bw, bh, col);
        else if (espCfg_.boxStyle == 2)  DrawCornerBox(dl, bx, by, bw, bh, col);

        if (espCfg_.healthBar && ents_[i].maxHealth > 0.f)
            DrawHealthBar(dl, bx, by, bh, ents_[i].health / ents_[i].maxHealth);

        if (espCfg_.armorBar && ents_[i].armor > 0.f) {
            float aw = 3.f, ax = bx + bw + 3.f;
            float af = std::clamp(ents_[i].armor / 100.f, 0.f, 1.f);
            float afh = bh * af;
            dl->AddRectFilled(ImVec2(ax,by), ImVec2(ax+aw,by+bh), IM_COL32(0,0,0,180));
            dl->AddRectFilled(ImVec2(ax,by+bh-afh), ImVec2(ax+aw,by+bh), IM_COL32(50,120,255,255));
        }

        if (espCfg_.distance) {
            char dt[32];
            std::snprintf(dt, sizeof dt, "%.0fm", static_cast<double>(ents_[i].dist));
            ImVec2 sz = ImGui::CalcTextSize(dt);
            dl->AddText(ImVec2(hd.x - sz.x*0.5f, ft.y + 2.f), IM_COL32(255,255,255,220), dt);
        }

        if (espCfg_.snapline) {
            dl->AddLine(ImVec2(sw*0.5f, sh), ImVec2(ft.x, ft.y), IM_COL32(255,255,255,80), 1.f);
        }

        if (espCfg_.headDot)
            dl->AddCircleFilled(ImVec2(hd.x, hd.y), 3.f, col);
    }
}

// ---- smooth aim ----

int Esp::FindTarget(float cx, float cy) const {
    int best = -1;
    float bd = aimCfg_.fov;
    for (size_t i = 0; i < ents_.size(); ++i) {
        Vec2 h = scrHead_[i];
        float dx = h.x - cx, dy = h.y - cy;
        float d = std::sqrt(dx*dx + dy*dy);
        if (d < bd) { bd = d; best = static_cast<int>(i); }
    }
    return best;
}

void Esp::MoveMouse(float dx, float dy) {
    INPUT inp{};
    inp.type = INPUT_MOUSE;
    inp.mi.dx = static_cast<LONG>(dx);
    inp.mi.dy = static_cast<LONG>(dy);
    inp.mi.dwFlags = MOUSEEVENTF_MOVE;
    SendInput(1, &inp, sizeof(INPUT));
}

void Esp::RenderAim(float sw, float sh) {
    float cx = sw*0.5f, cy = sh*0.5f;

    if (aimCfg_.drawFov && aimCfg_.enabled) {
        auto* dl = ImGui::GetBackgroundDrawList();
        dl->AddCircle(ImVec2(cx,cy), aimCfg_.fov, IM_COL32(255,255,255,40), 64, 1.f);
    }
    if (!aimCfg_.enabled || !sigsOk_) return;
    if (!(GetAsyncKeyState(aimCfg_.key) & 0x8000)) return;

    int t = FindTarget(cx, cy);
    if (t < 0) return;

    Vec2 h = scrHead_[static_cast<size_t>(t)];
    float dx = (h.x - cx) / aimCfg_.smooth;
    float dy = (h.y - cy) / aimCfg_.smooth;

    float spd = std::sqrt(dx*dx + dy*dy);
    if (spd > aimCfg_.maxSpeed) { float s = aimCfg_.maxSpeed / spd; dx *= s; dy *= s; }

    dx += (static_cast<float>(std::rand()) / static_cast<float>(RAND_MAX) - 0.5f) * aimCfg_.jitter;
    dy += (static_cast<float>(std::rand()) / static_cast<float>(RAND_MAX) - 0.5f) * aimCfg_.jitter;

    if (std::abs(dx) < 0.5f && std::abs(dy) < 0.5f) return;
    MoveMouse(dx, dy);
}

// ---- menu ----

void Esp::RenderMenu() {
    if (ImGui::BeginTabBar("##fmtabs")) {
        if (ImGui::BeginTabItem("ESP")) {
            ImGui::Checkbox("ESP ACIK", &espCfg_.enabled);
            ImGui::Combo("BOX", &espCfg_.boxStyle, "Kapali\0Tam\0Kose\0");
            ImGui::Checkbox("SAGLIK", &espCfg_.healthBar);
            ImGui::Checkbox("MESAFE", &espCfg_.distance);
            ImGui::Checkbox("CIZGI", &espCfg_.snapline);
            ImGui::Checkbox("KAFA", &espCfg_.headDot);
            ImGui::Checkbox("ZIRH", &espCfg_.armorBar);
            ImGui::Checkbox("OLULERI ATLA", &espCfg_.skipDead);
            ImGui::SliderFloat("MAX MESAFE", &espCfg_.maxDist, 50.f, 2000.f, "%.0f");
            ImGui::SliderFloat("KALINLIK", &espCfg_.boxThick, 0.5f, 4.f, "%.1f");
            ImGui::ColorEdit4("RENK", &espCfg_.color.x, ImGuiColorEditFlags_NoInputs);
            ImGui::EndTabItem();
        }
        if (ImGui::BeginTabItem("AIM")) {
            ImGui::Checkbox("AIM ASSIST", &aimCfg_.enabled);
            ImGui::SliderFloat("FOV", &aimCfg_.fov, 20.f, 500.f, "%.0f");
            ImGui::SliderFloat("YUMUSAKLIK", &aimCfg_.smooth, 1.f, 30.f, "%.1f");
            ImGui::SliderFloat("MAX HIZ", &aimCfg_.maxSpeed, 5.f, 100.f, "%.0f");
            ImGui::SliderFloat("TITRESIM", &aimCfg_.jitter, 0.f, 5.f, "%.1f");
            ImGui::Checkbox("FOV CEMBER", &aimCfg_.drawFov);
            const char* keys[] = {"SOL TIK","SAG TIK","ORTA TIK","X1","X2"};
            int ki = aimCfg_.key - 1;
            if (ki < 0 || ki > 4) ki = 1;
            if (ImGui::Combo("TUSA", &ki, keys, 5)) aimCfg_.key = ki + 1;
            ImGui::EndTabItem();
        }
        if (ImGui::BeginTabItem("AYAR")) {
            ImGui::Text("SCAN: %s  (phase %d)", sigsOk_ ? "TAMAM" : "ARANIYOR...", scanPhase_);
            ImGui::Text("PedFactory:  0x%llX", static_cast<unsigned long long>(pedFactory_));
            ImGui::Text("Replay:      0x%llX", static_cast<unsigned long long>(replayIface_));
            ImGui::Text("ViewMatrix:  0x%llX", static_cast<unsigned long long>(vmAddr_));
            ImGui::Text("Entities:    %d", static_cast<int>(ents_.size()));
            ImGui::Separator();
            ImGui::Checkbox("MATRIS TRANSPOZE", &matrixT_);
            if (ImGui::Button("TEKRAR TARA")) ResetScan();
            ImGui::EndTabItem();
        }
        ImGui::EndTabBar();
    }
}

// ---- settings ----

bool Esp::SaveSettings(const std::string& path) const {
    FILE* f = fopen(path.c_str(), "w");
    if (!f) return false;
    fprintf(f, "esp_enabled=%d\n",   espCfg_.enabled ? 1 : 0);
    fprintf(f, "esp_box=%d\n",       espCfg_.boxStyle);
    fprintf(f, "esp_health=%d\n",    espCfg_.healthBar ? 1 : 0);
    fprintf(f, "esp_dist=%d\n",      espCfg_.distance ? 1 : 0);
    fprintf(f, "esp_snap=%d\n",      espCfg_.snapline ? 1 : 0);
    fprintf(f, "esp_head=%d\n",      espCfg_.headDot ? 1 : 0);
    fprintf(f, "esp_armor=%d\n",     espCfg_.armorBar ? 1 : 0);
    fprintf(f, "esp_maxdist=%.0f\n", static_cast<double>(espCfg_.maxDist));
    fprintf(f, "aim_enabled=%d\n",   aimCfg_.enabled ? 1 : 0);
    fprintf(f, "aim_fov=%.0f\n",     static_cast<double>(aimCfg_.fov));
    fprintf(f, "aim_smooth=%.1f\n",  static_cast<double>(aimCfg_.smooth));
    fprintf(f, "aim_key=%d\n",       aimCfg_.key);
    fprintf(f, "aim_maxspeed=%.0f\n",static_cast<double>(aimCfg_.maxSpeed));
    fprintf(f, "aim_jitter=%.1f\n",  static_cast<double>(aimCfg_.jitter));
    fprintf(f, "matrix_t=%d\n",      matrixT_ ? 1 : 0);
    fclose(f);
    return true;
}

bool Esp::LoadSettings(const std::string& path) {
    FILE* f = fopen(path.c_str(), "r");
    if (!f) return false;
    char line[128];
    while (fgets(line, sizeof line, f)) {
        char k[64]{}, v[64]{};
        if (sscanf(line, " %63[^=]=%63s", k, v) != 2) continue;
        int iv = atoi(v);
        float fv = static_cast<float>(atof(v));
        if (!strcmp(k,"esp_enabled"))    espCfg_.enabled = iv!=0;
        else if (!strcmp(k,"esp_box"))   espCfg_.boxStyle = iv;
        else if (!strcmp(k,"esp_health"))espCfg_.healthBar = iv!=0;
        else if (!strcmp(k,"esp_dist"))  espCfg_.distance = iv!=0;
        else if (!strcmp(k,"esp_snap"))  espCfg_.snapline = iv!=0;
        else if (!strcmp(k,"esp_head"))  espCfg_.headDot = iv!=0;
        else if (!strcmp(k,"esp_armor")) espCfg_.armorBar = iv!=0;
        else if (!strcmp(k,"esp_maxdist"))espCfg_.maxDist = fv;
        else if (!strcmp(k,"aim_enabled"))aimCfg_.enabled = iv!=0;
        else if (!strcmp(k,"aim_fov"))    aimCfg_.fov = fv;
        else if (!strcmp(k,"aim_smooth")) aimCfg_.smooth = fv;
        else if (!strcmp(k,"aim_key"))    aimCfg_.key = iv;
        else if (!strcmp(k,"aim_maxspeed"))aimCfg_.maxSpeed = fv;
        else if (!strcmp(k,"aim_jitter")) aimCfg_.jitter = fv;
        else if (!strcmp(k,"matrix_t"))   matrixT_ = iv!=0;
    }
    fclose(f);
    return true;
}

}  // namespace fivem
