// AadhaarShield UI Utilities

function toggleSidebar(forceState) {
    const sidebar = document.getElementById("appSidebar");
    const overlay = document.getElementById("sidebarOverlay");
    if (!sidebar || !overlay) return;

    const shouldOpen = typeof forceState === "boolean"
        ? forceState
        : !sidebar.classList.contains("open");

    sidebar.classList.toggle("open", shouldOpen);
    overlay.classList.toggle("open", shouldOpen);
}

// Auto-dismiss flash alerts cleanly after 6s
document.addEventListener("DOMContentLoaded", () => {
    document.querySelectorAll(".flash-msg").forEach((el) => {
        setTimeout(() => {
            el.style.transition = "opacity 0.35s ease";
            el.style.opacity = "0";
            setTimeout(() => el.remove(), 350);
        }, 6000);
    });
});
