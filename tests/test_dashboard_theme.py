
import json
import re
import shutil
import subprocess
from pathlib import Path

import pytest


DASHBOARD_HTML = (
    Path(__file__).resolve().parents[1]
    / "api"
    / "dashboard"
    / "templates"
    / "dashboard.html"
)


def extract_inline_script():
    html = DASHBOARD_HTML.read_text(encoding="utf-8")
    scripts = re.findall(
        r"<script(?:\s[^>]*)?>([\s\S]*?)</script>",
        html,
    )
    assert scripts, "Expected inline dashboard script"
    return scripts[-1]


@pytest.mark.parametrize(
    ("saved_theme", "expected_dark"),
    [
        ("dark", True),
        ("light", False),
        (None, False),
    ],
)
def test_theme_initialization(saved_theme, expected_dark, tmp_path):
    run_theme_test(
        saved_theme=saved_theme,
        storage_error=None,
        expected_dark=expected_dark,
        toggle_after_init=False,
        tmp_path=tmp_path,
    )


@pytest.mark.parametrize(
    ("storage_error", "saved_theme", "expected_dark"),
    [
        # Read failure: saved preference cannot be accessed.
        ("read", None, False),

        # Write failure: saved preference can still be read.
        ("write", "light", False),
        ("write", "dark", True),
    ],
)
def test_theme_works_when_storage_throws(
    storage_error,
    saved_theme,
    expected_dark,
    tmp_path,
):
    run_theme_test(
        saved_theme=saved_theme,
        storage_error=storage_error,
        expected_dark=expected_dark,
        toggle_after_init=True,
        tmp_path=tmp_path,
    )


def run_theme_test(
    saved_theme,
    storage_error,
    expected_dark,
    toggle_after_init,
    tmp_path,
):
    node = shutil.which("node")
    if not node:
        pytest.skip("Node.js is required for dashboard theme tests")

    full_script = extract_inline_script()

    theme_start = full_script.index("function syncThemeControls")
    theme_end = full_script.index("function filterDocs", theme_start)

    theme_init_start = full_script.index(
        "(function () {",
        theme_end,
    )

    theme_init_end = full_script.index(
        "})();",
        theme_init_start,
    ) + len("})();")

    script_src = (
        full_script[theme_start:theme_end]
        + full_script[theme_init_start:theme_init_end]
    )

    harness = r"""
const assert = require('node:assert/strict');
const vm = require('node:vm');

function makeClassList() {
    const classes = new Set();

    return {
        add: (...names) => names.forEach(name => classes.add(name)),
        remove: (...names) => names.forEach(name => classes.delete(name)),
        contains: name => classes.has(name),
        toggle: (name, force) => {
            const shouldAdd = force === undefined
                ? !classes.has(name)
                : Boolean(force);

            if (shouldAdd) {
                classes.add(name);
            } else {
                classes.delete(name);
            }

            return shouldAdd;
        },
    };
}

function makeElement(id) {
    return {
        id,
        style: {},
        attributes: {},
        classList: makeClassList(),
        setAttribute(name, value) {
            this.attributes[name] = String(value);
        },
        getAttribute(name) {
            return this.attributes[name] ?? null;
        },
        addEventListener() {},
        querySelector() {
            return null;
        },
        closest() {
            return this;
        },
    };
}

const elements = {
    'theme-toggle': makeElement('theme-toggle'),
    'settings-theme-toggle': makeElement('settings-theme-toggle'),
    'theme-dot': makeElement('theme-dot'),
};

const documentElement = {
    classList: makeClassList(),
};

const config = __CONFIG__;

const storage = {
    theme: config.savedTheme,

    getItem(key) {
        if (config.storageError === 'read') {
            throw new Error('Storage read unavailable');
        }

        return key === 'theme' ? this.theme : null;
    },

    setItem(key, value) {
        if (config.storageError === 'write') {
            throw new Error('Storage write unavailable');
        }

        if (key === 'theme') {
            this.theme = String(value);
        }
    },
};

const sandbox = {
    document: {
        documentElement,
        getElementById: id => elements[id] || null,
        querySelectorAll: () => [],
        querySelector: () => null,
        addEventListener() {},
    },
    window: {
        innerWidth: 1280,
        getSelection: () => ({
            isCollapsed: true,
            toString: () => '',
        }),
    },
    localStorage: storage,
    lucide: {
        createIcons() {},
    },
    console,
    setTimeout: () => 1,
    setInterval: () => 1,
    fetch: async () => ({
        ok: true,
        json: async () => [],
    }),
    alert() {},
    confirm: () => false,
    prompt: () => null,
    Date,
    Math,
    JSON,
    Set,
    Array,
    Object,
    Number,
    String,
    Boolean,
    Promise,
    RegExp,
};

vm.createContext(sandbox);
vm.runInContext(__SCRIPT__, sandbox);

const isDark = documentElement.classList.contains('dark');

assert.equal(isDark, config.expectedDark);

assert.equal(
    elements['theme-toggle'].getAttribute('aria-pressed'),
    String(config.expectedDark)
);

assert.equal(
    elements['settings-theme-toggle'].getAttribute('aria-pressed'),
    String(config.expectedDark)
);

if (config.toggleAfterInit) {
    sandbox.toggleTheme();

    const expectedAfterToggle = !config.expectedDark;

    assert.equal(
        documentElement.classList.contains('dark'),
        expectedAfterToggle,
        'Theme should switch in the opposite direction'
    );

    assert.equal(
        elements['theme-toggle'].getAttribute('aria-pressed'),
        String(expectedAfterToggle)
    );

    assert.equal(
        elements['settings-theme-toggle'].getAttribute('aria-pressed'),
        String(expectedAfterToggle)
    );

    assert.equal(
        elements['theme-dot'].style.transform,
        expectedAfterToggle
            ? 'translateX(20px)'
            : 'translateX(0)'
    );

    if (config.storageError === null) {
        assert.equal(
            storage.theme,
            expectedAfterToggle ? 'dark' : 'light',
            'Theme preference should persist in browser storage'
        );
    }
}

console.log('OK');
""".replace("__SCRIPT__", json.dumps(script_src)).replace(
        "__CONFIG__",
        json.dumps(
            {
                "savedTheme": saved_theme,
                "storageError": storage_error,
                "expectedDark": expected_dark,
                "toggleAfterInit": toggle_after_init,
            }
        ),
    )

    harness_file = tmp_path / "theme_harness.cjs"
    harness_file.write_text(harness, encoding="utf-8")

    result = subprocess.run(
        [node, str(harness_file)],
        capture_output=True,
        text=True,
        timeout=20,
        check=False,
    )

    assert result.returncode == 0, (
        f"Theme JS test failed:\n"
        f"STDOUT:\n{result.stdout}\n"
        f"STDERR:\n{result.stderr}"
    )
    assert result.stdout.strip() == "OK"
