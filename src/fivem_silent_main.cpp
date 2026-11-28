// fivem_silent_main.cpp — FiveM silent aim overlay (no ESP, aim only)
// cut by lil bro

#include <windows.h>
#include <shellapi.h>
#include <d3d11.h>
#include <dxgi.h>
#include <dwmapi.h>

#include <algorithm>
#include <cstdarg>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <ctime>
#include <string>
#include <winternl.h>
#include <intrin.h>
#include <tlhelp32.h>

#include "imgui.h"
#include "imgui_impl_win32.h"
#include "imgui_impl_dx11.h"

#include "fivem_silent.h"
#include "fivem_rage.h"
#include "memory.h"
#include "syscall.h"

extern IMGUI_IMPL_API LRESULT ImGui_ImplWin32_WndProcHandler(HWND, UINT, WPARAM, LPARAM);

namespace {

void Stage(const char* fmt, ...) {
    va_list args; va_start(args, fmt);
    std::vfprintf(stdout, fmt, args);
    va_end(args);
    std::fputc('\n', stdout);
    std::fflush(stdout);
}

constexpr ULONGLONG kAttachGapMs = 2000;

struct Dx {
    ID3D11Device* device = nullptr;
    ID3D11DeviceContext* context = nullptr;
    IDXGISwapChain* swapChain = nullptr;
    ID3D11RenderTargetView* rtv = nullptr;
};

Dx g_dx;
UINT g_resizeW = 0, g_resizeH = 0;

template <typename T> void SafeRelease(T*& p) { if (p) { p->Release(); p = nullptr; } }

bool CreateRenderTarget() {
    ID3D11Texture2D* bb = nullptr;
    if (FAILED(g_dx.swapChain->GetBuffer(0, IID_PPV_ARGS(&bb))) || !bb) return false;
    HRESULT hr = g_dx.device->CreateRenderTargetView(bb, nullptr, &g_dx.rtv);
    bb->Release();
    return SUCCEEDED(hr);
}

void CleanupRenderTarget() { SafeRelease(g_dx.rtv); }

bool CreateDevice(HWND hwnd) {
    DXGI_SWAP_CHAIN_DESC sd{};
    sd.BufferCount = 2;
    sd.BufferDesc.Format = DXGI_FORMAT_R8G8B8A8_UNORM;
    sd.BufferDesc.RefreshRate = {0, 1};
    sd.Flags = DXGI_SWAP_CHAIN_FLAG_ALLOW_MODE_SWITCH;
    sd.BufferUsage = DXGI_USAGE_RENDER_TARGET_OUTPUT;
    sd.OutputWindow = hwnd;
    sd.SampleDesc.Count = 1;
    sd.Windowed = TRUE;
    sd.SwapEffect = DXGI_SWAP_EFFECT_DISCARD;

    const D3D_FEATURE_LEVEL levels[] = {D3D_FEATURE_LEVEL_11_0, D3D_FEATURE_LEVEL_10_0};
    D3D_FEATURE_LEVEL got{};
    HRESULT hr = D3D11CreateDeviceAndSwapChain(nullptr, D3D_DRIVER_TYPE_HARDWARE, nullptr, 0,
        levels, 2, D3D11_SDK_VERSION, &sd, &g_dx.swapChain, &g_dx.device, &got, &g_dx.context);
    if (hr == DXGI_ERROR_UNSUPPORTED)
        hr = D3D11CreateDeviceAndSwapChain(nullptr, D3D_DRIVER_TYPE_WARP, nullptr, 0,
            levels, 2, D3D11_SDK_VERSION, &sd, &g_dx.swapChain, &g_dx.device, &got, &g_dx.context);
    if (FAILED(hr)) return false;
    return CreateRenderTarget();
}

void CleanupDevice() {
    CleanupRenderTarget();
    SafeRelease(g_dx.swapChain); SafeRelease(g_dx.context); SafeRelease(g_dx.device);
}

void SetClickThrough(HWND hwnd, bool ct) {
    LONG_PTR ex = GetWindowLongPtrW(hwnd, GWL_EXSTYLE);
    ex = ct ? (ex | WS_EX_TRANSPARENT) : (ex & ~static_cast<LONG_PTR>(WS_EX_TRANSPARENT));
    SetWindowLongPtrW(hwnd, GWL_EXSTYLE, ex);
    if (!ct) SetForegroundWindow(hwnd);
}

void RandClassName(wchar_t* out, int len) {
    std::srand(static_cast<unsigned>(std::time(nullptr)) ^ GetCurrentProcessId());
    for (int i = 0; i < len - 1; i++) out[i] = L'a' + (std::rand() % 26);
    out[len - 1] = 0;
}

LRESULT CALLBACK WndProc(HWND hwnd, UINT msg, WPARAM wParam, LPARAM lParam) {
    if (ImGui_ImplWin32_WndProcHandler(hwnd, msg, wParam, lParam)) return 1;
    switch (msg) {
    case WM_SIZE:
        if (wParam != SIZE_MINIMIZED) { g_resizeW = LOWORD(lParam); g_resizeH = HIWORD(lParam); }
        return 0;
    case WM_SYSCOMMAND: if ((wParam & 0xfff0) == SC_KEYMENU) return 0; break;
    case WM_DESTROY: PostQuitMessage(0); return 0;
    default: break;
    }
    return DefWindowProcW(hwnd, msg, wParam, lParam);
}

struct WndFinder { DWORD pid; HWND result; };
static BOOL CALLBACK FindGameWndCb(HWND h, LPARAM lp) {
    auto* f = reinterpret_cast<WndFinder*>(lp);
    DWORD pid = 0;
    GetWindowThreadProcessId(h, &pid);
    if (pid == f->pid && IsWindowVisible(h)) {
        RECT r; GetClientRect(h, &r);
        if (r.right > 200 && r.bottom > 200) { f->result = h; return FALSE; }
    }
    return TRUE;
}
HWND FindGameWindow(DWORD pid) {
    WndFinder f{pid, nullptr};
    EnumWindows(FindGameWndCb, reinterpret_cast<LPARAM>(&f));
    return f.result;
}

DWORD FindFiveMProcess(const char* hint) {
    HANDLE snap = CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0);
    if (snap == INVALID_HANDLE_VALUE) return 0;
    PROCESSENTRY32W pe{}; pe.dwSize = sizeof pe;
    DWORD found = 0;
    for (BOOL ok = Process32FirstW(snap, &pe); ok; ok = Process32NextW(snap, &pe)) {
        char narrow[260]{};
        for (int i = 0; i < 259 && pe.szExeFile[i]; ++i)
            narrow[i] = pe.szExeFile[i] < 128 ? static_cast<char>(pe.szExeFile[i]) : '?';
        if (strstr(narrow, hint)) { found = pe.th32ProcessID; break; }
    }
    CloseHandle(snap);
    return found;
}

namespace bypass {

void HideThread() {
    using NtSIT = NTSTATUS(NTAPI*)(HANDLE, ULONG, PVOID, ULONG);
    HMODULE ntdll = GetModuleHandleW(L"ntdll.dll");
    if (!ntdll) return;
    auto fn = reinterpret_cast<NtSIT>(GetProcAddress(ntdll, "NtSetInformationThread"));
    if (!fn) return;
    fn(GetCurrentThread(), 0x11, nullptr, 0);
}

void ClearHeaders() {
    HMODULE base = GetModuleHandleW(nullptr);
    if (!base) return;
    auto dos = reinterpret_cast<PIMAGE_DOS_HEADER>(base);
    auto nt  = reinterpret_cast<PIMAGE_NT_HEADERS>(reinterpret_cast<BYTE*>(base) + dos->e_lfanew);
    DWORD sz = nt->OptionalHeader.SizeOfHeaders, old;
    if (VirtualProtect(base, sz, PAGE_READWRITE, &old)) {
        SecureZeroMemory(base, sz);
        VirtualProtect(base, sz, old, &old);
    }
}

void UnhookNtdll() {
    HMODULE ntdll = GetModuleHandleW(L"ntdll.dll");
    if (!ntdll) return;
    wchar_t sysDir[MAX_PATH]; GetSystemDirectoryW(sysDir, MAX_PATH);
    wchar_t path[MAX_PATH]; wsprintfW(path, L"%s\\ntdll.dll", sysDir);
    HANDLE file = CreateFileW(path, GENERIC_READ, FILE_SHARE_READ, nullptr, OPEN_EXISTING, 0, nullptr);
    if (file == INVALID_HANDLE_VALUE) return;
    HANDLE mapping = CreateFileMappingW(file, nullptr, PAGE_READONLY, 0, 0, nullptr);
    CloseHandle(file);
    if (!mapping) return;
    auto clean = reinterpret_cast<BYTE*>(MapViewOfFile(mapping, FILE_MAP_READ, 0, 0, 0));
    CloseHandle(mapping);
    if (!clean) return;
    auto cleanDos = reinterpret_cast<PIMAGE_DOS_HEADER>(clean);
    auto cleanNt  = reinterpret_cast<PIMAGE_NT_HEADERS>(clean + cleanDos->e_lfanew);
    auto sec = IMAGE_FIRST_SECTION(cleanNt);
    for (WORD i = 0; i < cleanNt->FileHeader.NumberOfSections; ++i, ++sec) {
        if (sec->Name[0] == '.' && sec->Name[1] == 't' &&
            sec->Name[2] == 'e' && sec->Name[3] == 'x' && sec->Name[4] == 't') {
            BYTE* dst = reinterpret_cast<BYTE*>(ntdll) + sec->VirtualAddress;
            BYTE* src = clean + sec->PointerToRawData;
            DWORD s = sec->Misc.VirtualSize, old;
            if (VirtualProtect(dst, s, PAGE_EXECUTE_READWRITE, &old)) {
                std::memcpy(dst, src, s);
                VirtualProtect(dst, s, old, &old);
            }
            break;
        }
    }
    UnmapViewOfFile(clean);
}

void EraseCommandLine() {
    auto* peb = reinterpret_cast<BYTE*>(__readgsqword(0x60));
    if (!peb) return;
    auto* params = *reinterpret_cast<BYTE**>(peb + 0x20);
    if (!params) return;
    auto* cmdLen = reinterpret_cast<USHORT*>(params + 0x70);
    auto* cmdBuf = *reinterpret_cast<wchar_t**>(params + 0x78);
    if (cmdBuf && *cmdLen > 0) { SecureZeroMemory(cmdBuf, *cmdLen); *cmdLen = 0; }
    auto* imgLen = reinterpret_cast<USHORT*>(params + 0x60);
    auto* imgBuf = *reinterpret_cast<wchar_t**>(params + 0x68);
    if (imgBuf && *imgLen > 0) { SecureZeroMemory(imgBuf, *imgLen); *imgLen = 0; }
}

bool g_applied = false;

void Apply() {
    if (g_applied) return;
    __try {
        UnhookNtdll();
        HideThread();
        EraseCommandLine();
        g_applied = true;
    } __except (EXCEPTION_EXECUTE_HANDLER) {
        // bypass crashed — survive without it
    }
}

}  // namespace bypass

void EnableDebugPriv() {
    HANDLE tok = nullptr;
    if (!OpenProcessToken(GetCurrentProcess(), TOKEN_ADJUST_PRIVILEGES | TOKEN_QUERY, &tok)) return;
    TOKEN_PRIVILEGES tp{};
    if (LookupPrivilegeValueW(nullptr, SE_DEBUG_NAME, &tp.Privileges[0].Luid)) {
        tp.PrivilegeCount = 1;
        tp.Privileges[0].Attributes = SE_PRIVILEGE_ENABLED;
        AdjustTokenPrivileges(tok, FALSE, &tp, sizeof tp, nullptr, nullptr);
    }
    CloseHandle(tok);
}

}  // namespace

static int RealMain() {
    HINSTANCE hInstance = GetModuleHandleW(nullptr);
    char rndTitle[16]; for (int i=0;i<12;i++) rndTitle[i]='a'+(std::rand()%26); rndTitle[12]=0;
    SetConsoleTitleA(rndTitle);

    Stage("=== JB SILENT AIM v2 ===");
    Stage("[boot] baslatiliyor...");
    EnableDebugPriv();

    rage::Offsets offsets;
    char exePath[MAX_PATH]{};
    GetModuleFileNameA(nullptr, exePath, MAX_PATH);
    std::string exeDir(exePath);
    auto slash = exeDir.find_last_of("\\/");
    if (slash != std::string::npos) exeDir = exeDir.substr(0, slash + 1);

    std::string cfgPath = exeDir + "fivem_offsets.cfg";
    if (rage::LoadOffsets(cfgPath, offsets))
        Stage("[config] fivem_offsets.cfg yuklendi");
    else {
        rage::SaveDefaultOffsets(cfgPath);
        rage::LoadOffsets(cfgPath, offsets);
        Stage("[config] fivem_offsets.cfg olusturuldu (varsayilan)");
    }

    std::string settingsPath = exeDir + "silent_settings.ini";

    Stage("[dx11] pencere olusturuluyor...");
    ImGui_ImplWin32_EnableDpiAwareness();
    wchar_t className[16]; RandClassName(className, 16);

    WNDCLASSEXW wc{};
    wc.cbSize = sizeof(wc); wc.style = CS_CLASSDC;
    wc.lpfnWndProc = WndProc; wc.hInstance = hInstance;
    wc.hCursor = LoadCursorW(nullptr, IDC_ARROW); wc.lpszClassName = className;
    if (!RegisterClassExW(&wc)) {
        MessageBoxA(nullptr, "Window class kayit hatasi!", "JB SILENT", MB_ICONERROR);
        system("pause");
        return 1;
    }

    int screenW = GetSystemMetrics(SM_CXSCREEN);
    int screenH = GetSystemMetrics(SM_CYSCREEN);
    Stage("[dx11] ekran: %dx%d", screenW, screenH);

    HWND hwnd = CreateWindowExW(
        WS_EX_TOPMOST | WS_EX_LAYERED | WS_EX_TRANSPARENT | WS_EX_TOOLWINDOW | WS_EX_NOACTIVATE,
        className, L"", WS_POPUP, 0, 0, screenW, screenH,
        nullptr, nullptr, hInstance, nullptr);
    if (!hwnd) {
        MessageBoxA(nullptr, "Pencere olusturulamadi!", "JB SILENT", MB_ICONERROR);
        system("pause");
        UnregisterClassW(className, hInstance); return 1;
    }

    SetLayeredWindowAttributes(hwnd, 0, 255, LWA_ALPHA);
    MARGINS margins{-1,-1,-1,-1}; DwmExtendFrameIntoClientArea(hwnd, &margins);
    // WDA_EXCLUDEFROMCAPTURE removed — kid wants screenshots to work
    // SetWindowDisplayAffinity(hwnd, 0x11);

    Stage("[dx11] device olusturuluyor...");
    if (!CreateDevice(hwnd)) {
        MessageBoxA(nullptr, "DX11 device olusturulamadi!\nGPU driver guncel mi?", "JB SILENT", MB_ICONERROR);
        system("pause");
        CleanupDevice(); DestroyWindow(hwnd); UnregisterClassW(className, hInstance); return 1;
    }
    Stage("[dx11] device OK");

    if (sc::g_sc.Init())
        Stage("[syscall] indirect stubs hazir");
    else
        Stage("[syscall] stubs basarisiz — WinAPI fallback");

    ShowWindow(hwnd, SW_SHOWDEFAULT);
    UpdateWindow(hwnd);

    Stage("[imgui] baslatiyor...");
    IMGUI_CHECKVERSION();
    ImGui::CreateContext();
    ImGuiIO& io = ImGui::GetIO();
    io.ConfigFlags |= ImGuiConfigFlags_NavEnableKeyboard;
    io.IniFilename = nullptr;
    ImGui::StyleColorsDark();
    ImGuiStyle& style = ImGui::GetStyle();
    style.WindowRounding = 6.f; style.FrameRounding = 3.f; style.TabRounding = 3.f;
    style.Colors[ImGuiCol_WindowBg] = ImVec4(0.06f, 0.06f, 0.08f, 0.96f);
    style.Colors[ImGuiCol_Tab] = ImVec4(0.12f, 0.12f, 0.18f, 1.f);
    style.Colors[ImGuiCol_TabSelected] = ImVec4(0.35f, 0.15f, 0.15f, 1.f);
    style.Colors[ImGuiCol_Header] = ImVec4(0.30f, 0.12f, 0.12f, 1.f);
    style.Colors[ImGuiCol_HeaderHovered] = ImVec4(0.40f, 0.15f, 0.15f, 1.f);
    style.Colors[ImGuiCol_SliderGrab] = ImVec4(0.70f, 0.20f, 0.20f, 1.f);
    style.Colors[ImGuiCol_CheckMark] = ImVec4(0.90f, 0.25f, 0.25f, 1.f);
    style.Colors[ImGuiCol_Button] = ImVec4(0.25f, 0.10f, 0.10f, 1.f);
    style.Colors[ImGuiCol_ButtonHovered] = ImVec4(0.40f, 0.15f, 0.15f, 1.f);

    ImGui_ImplWin32_Init(hwnd);
    ImGui_ImplDX11_Init(g_dx.device, g_dx.context);
    Stage("[imgui] OK");

    mem::Process proc;
    silent::SilentAim aim(proc, offsets);
    aim.LoadSettings(settingsPath);
    ULONGLONG nextAttachMs = 0;

    bool menuOpen = false;
    bool running  = true;
    HWND gameWindow = nullptr;
    const float clear[4] = {0.f, 0.f, 0.f, 0.f};
    bool attached = false;

    Stage("");
    Stage("========================================");
    Stage("  JB SILENT AIM HAZIR");
    Stage("  INS  = menu ac/kapa");
    Stage("  END  = cikis");
    Stage("  HOME = panik (hepsini kapat)");
    Stage("  F5   = offset yenile");
    Stage("  F6   = ayar kaydet");
    Stage("========================================");
    Stage("  FIVEM BEKLENIYOR...");
    Stage("  (bu pencereyi kucultebiirsin, kapatma)");
    Stage("");

    while (running) {
        MSG msg;
        while (PeekMessageW(&msg, nullptr, 0, 0, PM_REMOVE)) {
            TranslateMessage(&msg); DispatchMessageW(&msg);
            if (msg.message == WM_QUIT) running = false;
        }
        if (!running) break;
        if (GetAsyncKeyState(VK_END) & 1) break;
        if (GetAsyncKeyState(VK_HOME) & 1) {
            aim.aimCfg_.enabled = !aim.aimCfg_.enabled;
            aim.trigCfg_.enabled = false;
            Stage("[panik] aim=%s trigger=OFF", aim.aimCfg_.enabled ? "ON" : "OFF");
        }
        if (GetAsyncKeyState(VK_INSERT) & 1) { menuOpen = !menuOpen; SetClickThrough(hwnd, !menuOpen); }

        if (GetAsyncKeyState(VK_F5) & 1) {
            rage::Offsets nw;
            if (rage::LoadOffsets(cfgPath, nw)) {
                offsets = nw; aim.ResetScan();
                Stage("[config] fivem_offsets.cfg yeniden yuklendi");
            }
        }
        if (GetAsyncKeyState(VK_F6) & 1) {
            if (aim.SaveSettings(settingsPath)) Stage("[config] kaydedildi (F6)");
        }

        if (g_resizeW && g_resizeH) {
            CleanupRenderTarget();
            g_dx.swapChain->ResizeBuffers(0, g_resizeW, g_resizeH, DXGI_FORMAT_UNKNOWN, 0);
            g_resizeW = g_resizeH = 0;
            if (!CreateRenderTarget()) break;
        }

        if (proc && !proc.Alive()) {
            proc.Close(); gameWindow = nullptr; attached = false;
            bypass::g_applied = false;
            Stage("[detach] FiveM kapandi — yeniden bekleniyor");
        }
        if (!proc && GetTickCount64() >= nextAttachMs) {
            // try multiple process names
            DWORD pid = FindFiveMProcess(offsets.targetHint);
            if (!pid) pid = FindFiveMProcess("FiveM_GTAProcess");
            if (!pid) pid = FindFiveMProcess("GTA5.exe");
            if (!pid) pid = FindFiveMProcess("FiveM.exe");
            if (pid && proc.Attach(pid)) {
                Stage("*** FIVEM BAGLANDI pid=%lu ***", static_cast<unsigned long>(pid));
                attached = true;
                bypass::Apply();
                if (bypass::g_applied)
                    Stage("[bypass] ntdll unhook + thread hide OK");
            }
            nextAttachMs = GetTickCount64() + kAttachGapMs;
        }

        if (proc) {
            if (!gameWindow || !IsWindow(gameWindow))
                gameWindow = FindGameWindow(proc.Pid());
            if (gameWindow) {
                RECT r;
                if (GetWindowRect(gameWindow, &r)) {
                    int gw = r.right - r.left, gh = r.bottom - r.top;
                    if (gw > 0 && gh > 0)
                        SetWindowPos(hwnd, HWND_TOPMOST, r.left, r.top, gw, gh, SWP_NOACTIVATE);
                }
            }
        }

        float sw = io.DisplaySize.x, sh = io.DisplaySize.y;
        if (proc) {
            aim.Update(sw, sh);
            bool gameFocused = gameWindow && (GetForegroundWindow() == gameWindow);
            if (gameFocused) {
                aim.RunAim(sw, sh);
                aim.RunTrigger(sw, sh);
            }
            // throttled console diagnostic every 5 seconds
            static ULONGLONG lastDiag = 0;
            ULONGLONG nowD = GetTickCount64();
            if (nowD - lastDiag > 5000) {
                lastDiag = nowD;
                Stage("[diag] scan=%s phase=%d ent=%d PF=0x%llX RP=0x%llX VM=0x%llX",
                    aim.SigsFound() ? "OK" : "FAIL",
                    aim.ScanPhase(),
                    aim.EntityCount(),
                    static_cast<unsigned long long>(aim.PedFactory()),
                    static_cast<unsigned long long>(aim.ReplayIface()),
                    static_cast<unsigned long long>(aim.ViewMatrixAddr()));
            }
        }

        ImGui_ImplDX11_NewFrame();
        ImGui_ImplWin32_NewFrame();
        ImGui::NewFrame();

        if (menuOpen) {
            ImGui::SetNextWindowSize(ImVec2(420.f, 480.f), ImGuiCond_FirstUseEver);
            ImGui::Begin("JB SILENT AIM##menu", &menuOpen,
                ImGuiWindowFlags_NoCollapse | ImGuiWindowFlags_NoScrollbar);
            {
                float fps = io.Framerate;
                ImVec4 fpsCol = fps > 55.f ? ImVec4(0.3f, 0.9f, 0.4f, 1.f)
                              : fps > 30.f ? ImVec4(0.9f, 0.9f, 0.3f, 1.f)
                                           : ImVec4(0.9f, 0.3f, 0.3f, 1.f);
                ImGui::TextColored(fpsCol, "%.0f FPS", static_cast<double>(fps));
                ImGui::SameLine();
                ImU32 stCol = attached ? IM_COL32(100, 220, 120, 255) : IM_COL32(255, 80, 80, 255);
                ImGui::TextColored(ImGui::ColorConvertU32ToFloat4(stCol), "|  %s", attached ? "BAGLI" : "BEKLENIYOR");
                if (attached) {
                    ImGui::SameLine();
                    ImGui::TextColored(ImVec4(0.6f, 0.65f, 0.8f, 1.f), "|  %d hedef", aim.EntityCount());
                    if (aim.LockedTarget() >= 0) {
                        ImGui::SameLine();
                        ImGui::TextColored(ImVec4(0.9f, 0.3f, 0.3f, 1.f), "|  KILITLI");
                    }
                }
            }
            ImGui::Separator();
            aim.RenderMenu();
            ImGui::End();
            if (!menuOpen) SetClickThrough(hwnd, true);
        }

        ImDrawList* dl = ImGui::GetBackgroundDrawList();
        aim.RenderOverlay(dl, sw, sh);

        // always-visible diagnostic strip
        {
            ImFont* font = ImGui::GetFont();
            char pill[256];
            if (!attached) {
                std::snprintf(pill, sizeof pill, "JB SILENT  |  FIVEM BEKLENIYOR...");
            } else {
                std::snprintf(pill, sizeof pill,
                    "JB  |  SCAN:%s (p%d)  |  %d hedef  |  PF:%llX  RP:%llX  VM:%llX%s%s",
                    aim.SigsFound() ? "OK" : "...",
                    aim.ScanPhase(),
                    aim.EntityCount(),
                    static_cast<unsigned long long>(aim.PedFactory()),
                    static_cast<unsigned long long>(aim.ReplayIface()),
                    static_cast<unsigned long long>(aim.ViewMatrixAddr()),
                    aim.LockedTarget() >= 0 ? "  LOCK" : "",
                    aim.espCfg_.enabled ? "  ESP" : "");
            }
            ImVec2 sz = ImGui::CalcTextSize(pill);
            float px = 6.f, py = 3.f;
            dl->AddRectFilled(ImVec2(10, 10), ImVec2(10 + sz.x + px * 2, 10 + sz.y + py * 2),
                IM_COL32(8, 8, 12, 200), 4.f);
            ImU32 col = attached
                ? (aim.SigsFound() ? IM_COL32(100, 220, 120, 220) : IM_COL32(255, 200, 50, 220))
                : IM_COL32(255, 80, 80, 220);
            dl->AddText(font, font->FontSize, ImVec2(10 + px, 10 + py), col, pill);

            // second line: quick help
            if (!menuOpen) {
                const char* help = "INS=menu  END=cikis  F5=offset  F6=kaydet";
                dl->AddText(font, font->FontSize, ImVec2(10 + px, 10 + py + sz.y + 4.f),
                    IM_COL32(180, 180, 180, 140), help);
            }
        }

        ImGui::Render();
        g_dx.context->OMSetRenderTargets(1, &g_dx.rtv, nullptr);
        g_dx.context->ClearRenderTargetView(g_dx.rtv, clear);
        ImGui_ImplDX11_RenderDrawData(ImGui::GetDrawData());

        HRESULT hr = g_dx.swapChain->Present(0, 0);
        if (hr == DXGI_ERROR_DEVICE_REMOVED || hr == DXGI_ERROR_DEVICE_RESET) {
            ImGui_ImplDX11_Shutdown(); ImGui_ImplWin32_Shutdown();
            CleanupDevice(); Sleep(1000);
            if (!CreateDevice(hwnd)) break;
            ImGui_ImplWin32_Init(hwnd);
            ImGui_ImplDX11_Init(g_dx.device, g_dx.context);
            continue;
        }
    }

    aim.SaveSettings(settingsPath);
    Stage("[cikis] kapatiliyor...");
    ImGui_ImplDX11_Shutdown(); ImGui_ImplWin32_Shutdown();
    ImGui::DestroyContext(); CleanupDevice();
    DestroyWindow(hwnd); UnregisterClassW(className, hInstance);
    return 0;
}

int main() {
    std::printf("JB SILENT AIM — baslatiliyor...\n");
    std::fflush(stdout);
    __try {
        return RealMain();
    } __except (EXCEPTION_EXECUTE_HANDLER) {
        std::printf("\n!!! CRASH !!! kod: 0x%08lX\n", GetExceptionCode());
        std::printf("bu ekrani screenshot al, gonder.\n");
        std::fflush(stdout);
        MessageBoxA(nullptr, "CRASH oldu! konsoldaki kodu gonder.", "JB SILENT", MB_ICONERROR);
        system("pause");
        return 1;
    }
}
