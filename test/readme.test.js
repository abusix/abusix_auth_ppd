'use strict';

// Checks that the install instructions in README.md point to the supported
// source, the master branch of the abusix/abusix_auth_ppd GitHub repository.

const test = require('node:test');
const assert = require('node:assert');
const fs = require('node:fs');
const path = require('node:path');

const SUPPORTED_SOURCE = 'https://github.com/abusix/abusix_auth_ppd';
const readme = fs.readFileSync(path.join(__dirname, '..', 'README.md'), 'utf8');

function installSection() {
    const match = readme.match(/^## Installation from source\s*$([\s\S]*?)(?=^## )/m);
    assert.ok(match, 'README.md has an "Installation from source" section');
    return match[1];
}

test('source install clones the supported GitHub repository', () => {
    const clones = [...installSection().matchAll(/git clone\s+(?:-\S+\s+)*(\S+)/g)].map((m) => m[1]);
    assert.ok(clones.length > 0, 'the install section has a git clone command');
    for (const url of clones) {
        assert.ok(
            url === SUPPORTED_SOURCE || url === SUPPORTED_SOURCE + '.git',
            `git clone points to ${url}, expected ${SUPPORTED_SOURCE}.git`
        );
    }
});

test('README does not point to the old GitLab mirror', () => {
    assert.doesNotMatch(readme, /gitlab\.com\/abusix-public/);
});
