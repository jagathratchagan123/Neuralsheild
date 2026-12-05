/* =====================================================
   NEURALSHIELD AI - AUTHENTICATION PAGE LOGIC
   ===================================================== */

const API_HOST = window.location.hostname === "localhost" ? "localhost" : "127.0.0.1";
const API_URL = `http://${API_HOST}:5000`;

const loginTabBtn = document.getElementById("loginTabBtn");
const registerTabBtn = document.getElementById("registerTabBtn");
const loginForm = document.getElementById("loginForm");
const registerForm = document.getElementById("registerForm");
const authAlert = document.getElementById("authAlert");
const authEyebrow = document.getElementById("authEyebrow");
const authHeading = document.getElementById("authHeading");
const authSubheading = document.getElementById("authSubheading");
const authBackendStatus = document.getElementById("authBackendStatus");

const activeSessionBanner = document.getElementById("activeSessionBanner");
const activeSessionUser = document.getElementById("activeSessionUser");
const activeSessionEmail = document.getElementById("activeSessionEmail");
const authLogoutBtn = document.getElementById("authLogoutBtn");

const loginEmailInput = document.getElementById("loginEmail");
const loginPasswordInput = document.getElementById("loginPassword");
const loginSubmitBtn = document.getElementById("loginSubmitBtn");

const regUsernameInput = document.getElementById("regUsername");
const regEmailInput = document.getElementById("regEmail");
const regPasswordInput = document.getElementById("regPassword");
const regConfirmPasswordInput = document.getElementById("regConfirmPassword");
const registerSubmitBtn = document.getElementById("registerSubmitBtn");

function refreshAuthIcons() {
    if (window.lucide) {
        window.lucide.createIcons();
    }
}

function showAlert(message, type = "info") {
    if (!authAlert) return;

    authAlert.hidden = false;
    authAlert.className = `auth-alert auth-alert-${type}`;
    authAlert.textContent = message;
}

function clearAlert() {
    if (!authAlert) return;
    authAlert.hidden = true;
    authAlert.textContent = "";
    authAlert.className = "auth-alert";
}

function setAuthMode(mode, options = {}) {
    const isRegister = mode === "register";

    if (!options.preserveAlert) {
        clearAlert();
    }

    loginTabBtn?.classList.toggle("active", !isRegister);
    registerTabBtn?.classList.toggle("active", isRegister);

    loginTabBtn?.setAttribute("aria-selected", String(!isRegister));
    registerTabBtn?.setAttribute("aria-selected", String(isRegister));

    if (loginForm) loginForm.hidden = isRegister;
    if (registerForm) registerForm.hidden = !isRegister;

    if (isRegister) {
        if (authEyebrow) authEyebrow.textContent = "NEW OPERATOR SIGN UP";
        if (authHeading) authHeading.textContent = "Create Your Account";
        if (authSubheading) {
            authSubheading.textContent = "Register a new account to save your scans and forensic reports.";
        }
    } else {
        if (authEyebrow) authEyebrow.textContent = "OPERATOR AUTHENTICATION";
        if (authHeading) authHeading.textContent = "Sign In to NeuralShield";
        if (authSubheading) {
            authSubheading.textContent = "Enter your registered email and password to continue.";
        }
    }

    refreshAuthIcons();
}

async function authRequest(endpoint, options = {}) {
    const response = await fetch(`${API_URL}${endpoint}`, {
        ...options,
        credentials: "include",
        headers: {
            "Content-Type": "application/json",
            ...(options.headers || {})
        }
    });

    const data = await response.json().catch(() => ({}));
    return { response, data };
}

async function checkBackendHealth() {
    if (!authBackendStatus) return;

    try {
        const { response } = await authRequest("/health", { method: "GET" });
        if (response.ok) {
            authBackendStatus.innerHTML = '<span class="status-dot"></span><span>API ONLINE</span>';
            authBackendStatus.classList.remove("offline");
        } else {
            throw new Error("Health check failed");
        }
    } catch {
        authBackendStatus.innerHTML = '<span class="status-dot offline-dot"></span><span>API OFFLINE</span>';
        authBackendStatus.classList.add("offline");
        showAlert(
            "Backend server is not reachable at http://127.0.0.1:5000. Start Backend/app.py to sign in or register.",
            "error"
        );
    }
}

async function checkCurrentSession() {
    if (!activeSessionBanner) return;

    try {
        const { response, data } = await authRequest("/me", { method: "GET" });
        if (response.ok && data.success && data.user) {
            activeSessionBanner.hidden = false;
            if (activeSessionUser) {
                activeSessionUser.textContent = data.user.username || "Operator";
            }
            if (activeSessionEmail) {
                activeSessionEmail.textContent = data.user.email || "";
            }
            refreshAuthIcons();
        } else {
            activeSessionBanner.hidden = true;
        }
    } catch {
        activeSessionBanner.hidden = true;
    }
}

function setSubmitting(button, isLoading, defaultLabel, loadingLabel) {
    if (!button) return;
    button.disabled = isLoading;
    const span = button.querySelector("span");
    if (span) {
        span.textContent = isLoading ? loadingLabel : defaultLabel;
    }
}

loginTabBtn?.addEventListener("click", () => setAuthMode("login"));
registerTabBtn?.addEventListener("click", () => setAuthMode("register"));

document.querySelectorAll("[data-switch]").forEach(btn => {
    btn.addEventListener("click", () => {
        setAuthMode(btn.dataset.switch || "login");
    });
});

document.querySelectorAll(".password-toggle").forEach(toggle => {
    toggle.addEventListener("click", () => {
        const targetId = toggle.dataset.target;
        const input = targetId ? document.getElementById(targetId) : null;
        if (!input) return;

        const nextType = input.type === "password" ? "text" : "password";
        input.type = nextType;
        toggle.innerHTML = nextType === "password"
            ? '<i data-lucide="eye"></i>'
            : '<i data-lucide="eye-off"></i>';
        refreshAuthIcons();
    });
});

loginForm?.addEventListener("submit", async event => {
    event.preventDefault();
    clearAlert();

    const email = (loginEmailInput?.value || "").trim().toLowerCase();
    const password = loginPasswordInput?.value || "";

    if (!email || !password) {
        showAlert("Please enter both your email and password.", "error");
        return;
    }

    setSubmitting(loginSubmitBtn, true, "Sign In", "Signing In...");

    try {
        const { response, data } = await authRequest("/login", {
            method: "POST",
            body: JSON.stringify({ email, password })
        });

        if (!response.ok || !data.success) {
            showAlert(data.message || "Invalid email or password.", "error");
            return;
        }

        if (data.user) {
            localStorage.setItem("nsAuthUser", JSON.stringify(data.user));
        }

        showAlert("Login successful! Redirecting to Command Center...", "success");
        await checkCurrentSession();

        setTimeout(() => {
            window.location.href = "index.html";
        }, 700);
    } catch {
        showAlert(
            "Unable to reach the backend server at http://127.0.0.1:5000.",
            "error"
        );
    } finally {
        setSubmitting(loginSubmitBtn, false, "Sign In", "Signing In...");
    }
});

registerForm?.addEventListener("submit", async event => {
    event.preventDefault();
    clearAlert();

    const username = (regUsernameInput?.value || "").trim();
    const email = (regEmailInput?.value || "").trim().toLowerCase();
    const password = regPasswordInput?.value || "";
    const confirmPassword = regConfirmPasswordInput?.value || "";

    if (!username || !email || !password || !confirmPassword) {
        showAlert("Please fill in all registration fields.", "error");
        return;
    }

    if (!/^[^@\s]+@[^@\s]+\.[^@\s]+$/.test(email)) {
        showAlert("Enter a valid email address.", "error");
        return;
    }

    if (password.length < 8) {
        showAlert("Password must contain at least 8 characters.", "error");
        return;
    }

    if (password !== confirmPassword) {
        showAlert("Passwords do not match. Please re-enter them.", "error");
        return;
    }

    setSubmitting(registerSubmitBtn, true, "Create Account", "Creating Account...");

    try {
        const { response, data } = await authRequest("/register", {
            method: "POST",
            body: JSON.stringify({ username, email, password })
        });

        if (response.status === 409 || data.already_exists) {
            // User already created: switch to Login view with email prefilled.
            if (loginEmailInput) {
                loginEmailInput.value = email;
            }
            if (loginPasswordInput) {
                loginPasswordInput.value = "";
            }
            setAuthMode("login", { preserveAlert: true });
            showAlert(
                "An account with this email is already registered. Please sign in below.",
                "info"
            );
            loginPasswordInput?.focus();
            return;
        }

        if (!response.ok || !data.success) {
            showAlert(data.message || "Could not create account.", "error");
            return;
        }

        if (loginEmailInput) {
            loginEmailInput.value = email;
        }
        if (loginPasswordInput) {
            loginPasswordInput.value = "";
        }
        registerForm.reset();
        setAuthMode("login", { preserveAlert: true });
        showAlert(
            data.message || "Registration successful. You can now sign in.",
            "success"
        );
        loginPasswordInput?.focus();
    } catch {
        showAlert(
            "Unable to reach the backend server at http://127.0.0.1:5000.",
            "error"
        );
    } finally {
        setSubmitting(registerSubmitBtn, false, "Create Account", "Creating Account...");
    }
});

authLogoutBtn?.addEventListener("click", async () => {
    try {
        await authRequest("/logout", { method: "POST" });
        localStorage.removeItem("nsAuthUser");
        if (activeSessionBanner) activeSessionBanner.hidden = true;
        showAlert("Signed out successfully. You can sign in or register another account.", "info");
    } catch {
        showAlert("Could not sign out right now.", "error");
    }
});

document.addEventListener("DOMContentLoaded", async () => {
    const params = new URLSearchParams(window.location.search);
    const initialMode = params.get("mode") === "register" ? "register" : "login";
    setAuthMode(initialMode);
    refreshAuthIcons();

    await checkBackendHealth();
    await checkCurrentSession();
});

