(function () {
    const storagePrefix = 'rfid-gate-firmware-warning-dismissed:';
    let activeMismatchKey = '';
    let lastSoundKey = '';

    function escapeHtml(value) {
        return String(value ?? '')
            .replaceAll('&', '&amp;')
            .replaceAll('<', '&lt;')
            .replaceAll('>', '&gt;')
            .replaceAll('"', '&quot;')
            .replaceAll("'", '&#039;');
    }

    function dismissedKey(expected, detected, runtimeId) {
        return `${storagePrefix}${runtimeId || 'current'}:${expected || 'unknown'}:${detected || 'unknown'}`;
    }

    function isDismissed(expected, detected, runtimeId) {
        try {
            return localStorage.getItem(dismissedKey(expected, detected, runtimeId)) === '1';
        } catch (error) {
            return false;
        }
    }

    function markDismissed(expected, detected, runtimeId) {
        try {
            localStorage.setItem(dismissedKey(expected, detected, runtimeId), '1');
        } catch (error) {
            // Local storage can be unavailable in restricted browser modes.
        }
    }

    function ensureModal() {
        let modal = document.getElementById('firmware-warning-modal');
        if (modal) return modal;

        modal = document.createElement('div');
        modal.id = 'firmware-warning-modal';
        modal.className = 'firmware-warning-backdrop';
        modal.setAttribute('aria-hidden', 'true');
        modal.innerHTML = `
            <div class="firmware-warning-dialog" role="dialog" aria-modal="true" aria-labelledby="firmware-warning-title">
                <div class="firmware-warning-icon">
                    <i class="fa-solid fa-triangle-exclamation"></i>
                </div>
                <div class="firmware-warning-content">
                    <div class="muted-label">Arduino software update required</div>
                    <h3 id="firmware-warning-title">Arduino software version mismatch</h3>
                    <p>
                        Some web application features require the latest Arduino update to function correctly.
                        Please contact your admin to get the latest update.
                    </p>
                    <div class="firmware-warning-details" id="firmware-warning-details"></div>
                    <label class="firmware-warning-check" for="firmware-warning-understand">
                        <input type="checkbox" id="firmware-warning-understand">
                        <span>I understand</span>
                    </label>
                    <div class="firmware-warning-actions">
                        <button class="command-button firmware-warning-dismiss" type="button" id="firmware-warning-dismiss" disabled>
                            Dismiss
                        </button>
                    </div>
                </div>
            </div>
        `;

        document.body.appendChild(modal);
        const checkbox = modal.querySelector('#firmware-warning-understand');
        const dismissButton = modal.querySelector('#firmware-warning-dismiss');
        checkbox.addEventListener('change', () => {
            dismissButton.disabled = !checkbox.checked;
        });
        dismissButton.addEventListener('click', () => {
            const expected = modal.dataset.expected || '';
            const detected = modal.dataset.detected || '';
            const runtimeId = modal.dataset.runtimeId || '';
            markDismissed(expected, detected, runtimeId);
            hideModal();
        });
        return modal;
    }

    function scheduleTone(context, startAt, frequency, duration, gainValue) {
        const oscillator = context.createOscillator();
        const gain = context.createGain();

        oscillator.type = 'sawtooth';
        oscillator.frequency.setValueAtTime(frequency, startAt);
        gain.gain.setValueAtTime(0.0001, startAt);
        gain.gain.exponentialRampToValueAtTime(gainValue, startAt + 0.015);
        gain.gain.exponentialRampToValueAtTime(0.0001, startAt + duration);

        oscillator.connect(gain);
        gain.connect(context.destination);
        oscillator.start(startAt);
        oscillator.stop(startAt + duration + 0.03);
    }

    function playWarningSound(mismatchKey) {
        if (lastSoundKey === mismatchKey) return;
        lastSoundKey = mismatchKey;

        try {
            const AudioContextClass = window.AudioContext || window.webkitAudioContext;
            if (!AudioContextClass) return;

            const context = new AudioContextClass();
            const play = () => {
                const now = context.currentTime + 0.04;
                scheduleTone(context, now, 740, 0.16, 0.08);
                scheduleTone(context, now + 0.24, 560, 0.16, 0.08);
                scheduleTone(context, now + 0.48, 740, 0.22, 0.09);
            };

            if (context.state === 'suspended') {
                context.resume().then(play).catch(() => {});
            } else {
                play();
            }
        } catch (error) {
            // Browsers can block sound until the user interacts with the page.
        }
    }

    function showModal(status) {
        const expected = status.firmware_expected || 'unknown';
        const detected = status.firmware_version || 'unknown';
        const runtimeId = status.app_runtime_id || 'current';
        const mismatchKey = `${runtimeId}:${expected}:${detected}`;
        if (isDismissed(expected, detected, runtimeId)) return;

        const modal = ensureModal();
        if (
            modal.classList.contains('active') &&
            modal.dataset.runtimeId === runtimeId &&
            modal.dataset.expected === expected &&
            modal.dataset.detected === detected
        ) {
            return;
        }

        modal.dataset.expected = expected;
        modal.dataset.detected = detected;
        modal.dataset.runtimeId = runtimeId;
        modal.querySelector('#firmware-warning-understand').checked = false;
        modal.querySelector('#firmware-warning-dismiss').disabled = true;
        modal.querySelector('#firmware-warning-details').innerHTML = `
            <div><span>Required version</span><strong>${escapeHtml(expected)}</strong></div>
            <div><span>Detected version</span><strong>${escapeHtml(detected)}</strong></div>
            <div><span>Checked at</span><strong>${escapeHtml(status.firmware_checked_at || 'Latest Arduino report')}</strong></div>
        `;
        modal.classList.add('active');
        modal.setAttribute('aria-hidden', 'false');
        document.body.classList.add('firmware-warning-open');
        activeMismatchKey = mismatchKey;
        playWarningSound(mismatchKey);
    }

    function hideModal() {
        const modal = document.getElementById('firmware-warning-modal');
        if (!modal) return;
        modal.classList.remove('active');
        modal.setAttribute('aria-hidden', 'true');
        document.body.classList.remove('firmware-warning-open');
    }

    function inspectStatus(status) {
        if (!status || !status.firmware_version) return;
        const expected = status.firmware_expected || '';
        const detected = status.firmware_version || '';
        const runtimeId = status.app_runtime_id || 'current';
        const mismatchKey = `${runtimeId}:${expected}:${detected}`;

        if (status.firmware_ok === true) {
            if (activeMismatchKey) hideModal();
            activeMismatchKey = '';
            lastSoundKey = '';
            return;
        }

        showModal(status);
        activeMismatchKey = mismatchKey;
    }

    window.RFIDFirmwareWarning = {
        inspectStatus,
    };
})();
