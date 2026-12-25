#include "core/app.h"
#include "diagnostics/logger.h"

#include <windows.h>
#include <objbase.h>

int WINAPI wWinMain(HINSTANCE hInstance, HINSTANCE, LPWSTR, int nCmdShow) {
    SetProcessDpiAwarenessContext(DPI_AWARENESS_CONTEXT_PER_MONITOR_AWARE_V2);
    HRESULT hr = CoInitializeEx(nullptr, COINIT_APARTMENTTHREADED);
    (void)hr;

    gitload::diagnostics::Logger::instance().init();
    gitload::diagnostics::Logger::instance().info("app", "GitLoad starting (developed by papiniz)");

    gitload::core::App app;
    if (!app.initialize(hInstance, nCmdShow)) {
        CoUninitialize();
        return 1;
    }

    int rc = app.run_message_loop();
    CoUninitialize();
    return rc;
}
