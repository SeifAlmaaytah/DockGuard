(function () {
    const storageKey = 'rfid-gate-theme';
    const root = document.documentElement;

    function preferredTheme() {
        return window.matchMedia && window.matchMedia('(prefers-color-scheme: light)').matches
            ? 'light'
            : 'dark';
    }

    function applyTheme(theme) {
        const normalized = theme === 'light' ? 'light' : 'dark';
        root.dataset.theme = normalized;
        localStorage.setItem(storageKey, normalized);

        document.querySelectorAll('[data-theme-toggle]').forEach(button => {
            const nextTheme = normalized === 'dark' ? 'light' : 'dark';
            button.setAttribute('aria-label', `Switch to ${nextTheme} mode`);
            button.setAttribute('title', `Switch to ${nextTheme} mode`);
        });
    }

    window.rfidGateTheme = {
        apply: applyTheme,
        toggle: () => applyTheme(root.dataset.theme === 'light' ? 'dark' : 'light'),
    };

    document.addEventListener('DOMContentLoaded', () => {
        applyTheme(localStorage.getItem(storageKey) || root.dataset.theme || preferredTheme());

        document.querySelectorAll('[data-theme-toggle]').forEach(button => {
            button.addEventListener('click', () => window.rfidGateTheme.toggle());
        });

        document.querySelectorAll('[data-password-toggle]').forEach(button => {
            button.addEventListener('click', () => {
                const input = document.getElementById(button.dataset.passwordToggle);
                if (!input) return;

                const isHidden = input.type === 'password';
                input.type = isHidden ? 'text' : 'password';
                button.innerHTML = isHidden
                    ? '<i class="fa-solid fa-eye-slash"></i>'
                    : '<i class="fa-solid fa-eye"></i>';
                button.setAttribute('aria-label', isHidden ? 'Hide password' : 'Show password');
                input.focus();
            });
        });

        document.querySelectorAll('[data-password-confirm-for]').forEach(confirmInput => {
            const target = document.getElementById(confirmInput.dataset.passwordConfirmFor);
            if (!target) return;

            const validate = () => {
                const mismatch = target.value !== confirmInput.value;
                confirmInput.setCustomValidity(mismatch ? 'Password confirmation does not match.' : '');
            };
            target.addEventListener('input', validate);
            confirmInput.addEventListener('input', validate);
            confirmInput.form?.addEventListener('submit', event => {
                validate();
                if (!confirmInput.checkValidity()) {
                    event.preventDefault();
                    confirmInput.reportValidity();
                }
            });
        });
    });
}());
