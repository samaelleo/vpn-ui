// List of popular services for VLESS Reality Target/SNI randomization
const REALITY_TARGETS = [
    { target: 'www.apple.com:443', sni: 'www.apple.com' },
    { target: 'www.icloud.com:443', sni: 'www.icloud.com' },
    { target: 'updates.cdn-apple.com:443', sni: 'updates.cdn-apple.com' },
    { target: 'fonts.googleapis.com:443', sni: 'fonts.googleapis.com' },
    { target: 'ajax.googleapis.com:443', sni: 'ajax.googleapis.com' },
    { target: 'fonts.gstatic.com:443', sni: 'fonts.gstatic.com' },
    { target: 'dl.google.com:443', sni: 'dl.google.com' },
    { target: 'www.microsoft.com:443', sni: 'www.microsoft.com' },
    { target: 'learn.microsoft.com:443', sni: 'learn.microsoft.com' },
    { target: 'www.amazon.com:443', sni: 'www.amazon.com' },
    { target: 'aws.amazon.com:443', sni: 'aws.amazon.com' },
    { target: 'www.oracle.com:443', sni: 'www.oracle.com' },
    { target: 'www.nvidia.com:443', sni: 'www.nvidia.com' },
    { target: 'www.amd.com:443', sni: 'www.amd.com' },
    { target: 'www.intel.com:443', sni: 'www.intel.com' },
    { target: 'www.samsung.com:443', sni: 'www.samsung.com' },
    { target: 'www.cisco.com:443', sni: 'www.cisco.com' },
    { target: 'www.adobe.com:443', sni: 'www.adobe.com' },
    { target: 'www.tesla.com:443', sni: 'www.tesla.com' },
    { target: 'www.sony.com:443', sni: 'www.sony.com' }
];

/**
 * Returns a random Reality target configuration from the predefined list.
 * Avoids repeating currentTarget when called interactively.
 * @param {string} [currentTarget]
 * @returns {Object} Object with target and sni properties
 */
function getRandomRealityTarget(currentTarget = '') {
    const pool = currentTarget
        ? REALITY_TARGETS.filter(item => item.target !== currentTarget)
        : REALITY_TARGETS;
    const list = pool.length > 0 ? pool : REALITY_TARGETS;
    const randomIndex = Math.floor(Math.random() * list.length);
    const selected = list[randomIndex];
    // Return a copy to avoid reference issues
    return {
        target: selected.target,
        sni: selected.sni
    };
}
