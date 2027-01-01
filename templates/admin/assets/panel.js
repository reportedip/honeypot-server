/* Progressive enhancement only: every page works without this file,
   except the AI content generator, which runs one request per post. */
(function () {
    'use strict';

    document.documentElement.classList.add('rip-js');

    var menu = document.querySelector('.rip-menu-btn');
    var nav = document.getElementById('rip-nav');
    if (menu && nav) {
        menu.addEventListener('click', function () {
            menu.setAttribute('aria-expanded', String(nav.classList.toggle('is-open')));
        });
    }

    document.addEventListener('submit', function (event) {
        var question = event.target.getAttribute('data-confirm');
        if (question && !window.confirm(question)) {
            event.preventDefault();
        }
    });

    // Chart: show the hovered bucket below the bars. The same numbers are in the table.
    document.querySelectorAll('.rip-chart').forEach(function (chart) {
        var readout = chart.querySelector('.rip-chart__readout');
        var initial = readout.textContent;
        chart.addEventListener('pointerover', function (event) {
            readout.textContent = event.target.getAttribute('data-value') || initial;
        });
        chart.addEventListener('pointerleave', function () {
            readout.textContent = initial;
        });
    });

    // Webhook presets
    var presets = {
        generic: { format: 'json', headers: '', template: '', url: '' },
        abuseipdb: {
            format: 'custom',
            headers: 'Key: YOUR_ABUSEIPDB_API_KEY\nAccept: application/json',
            template: 'ip={{ip_url}}&categories={{abuseipdb_categories}}&comment={{comment_url}}',
            url: 'https://api.abuseipdb.com/api/v2/report'
        },
        slack: {
            format: 'custom', headers: '',
            template: '{"text":"Honeypot detection from {{ip_json}} (severity {{severity}}): {{comment_json}}"}',
            url: 'https://hooks.slack.com/services/YOUR/WEBHOOK/PATH'
        },
        discord: {
            format: 'custom', headers: '',
            template: '{"content":"Honeypot detection from {{ip_json}} (severity {{severity}}): {{comment_json}}"}',
            url: 'https://discord.com/api/webhooks/YOUR/WEBHOOK-PATH'
        }
    };
    document.querySelectorAll('[data-preset]').forEach(function (button) {
        button.addEventListener('click', function () {
            var preset = presets[button.getAttribute('data-preset')];
            document.getElementById('wh-method').value = 'POST';
            document.getElementById('wh-format').value = preset.format;
            document.getElementById('wh-headers').value = preset.headers;
            document.getElementById('wh-template').value = preset.template;
            if (preset.url !== '') {
                document.getElementById('wh-url').value = preset.url;
            }
            document.getElementById('wh-url').focus();
        });
    });

    // AI content generator
    var form = document.getElementById('gen-form');
    if (!form) {
        return;
    }
    var base = form.getAttribute('data-base');
    var csrf = form.elements.csrf_token.value;
    var byId = function (id) { return document.getElementById(id); };

    function topics(niche, count) {
        var n = niche || 'general business topics';
        return [
            'Getting started with ' + n, 'Top tips for ' + n + ' success', 'Common mistakes in ' + n,
            'The future of ' + n, 'How to improve your ' + n + ' strategy', 'A beginner\'s guide to ' + n,
            'Best practices for ' + n, 'Why ' + n + ' matters for your business', n + ' trends you should know',
            'Expert advice on ' + n
        ].slice(0, count);
    }

    function post(path, fields) {
        fields.csrf_token = csrf;
        return fetch(base + path, { method: 'POST', body: new URLSearchParams(fields) })
            .then(function (response) { return response.json(); });
    }

    function log(text) {
        var item = document.createElement('li');
        item.textContent = text;
        byId('gen-log').appendChild(item);
    }

    function addResult(entry, index) {
        var node = byId('gen-item').content.cloneNode(true);
        node.querySelector('[data-title]').textContent = entry.title || 'Untitled';
        node.querySelector('[data-meta]').textContent = [entry.author, entry.category, entry.published_date].filter(Boolean).join(', ');
        node.querySelector('[data-excerpt]').textContent = entry.excerpt || '';
        node.querySelector('[name="save_indices[]"]').value = index;
        byId('gen-items').appendChild(node);
        byId('gen-results').hidden = false;
    }

    form.addEventListener('submit', function (event) {
        event.preventDefault();
        var count = Math.max(1, Math.min(10, parseInt(form.elements.count.value, 10) || 3));
        var list = topics(form.elements.niche.value.trim(), count);
        var fields = { language: form.elements.language.value, style: form.elements.style.value.trim() };
        var failed = 0;

        form.hidden = true;
        byId('gen-progress').hidden = false;
        byId('gen-bar').max = count;
        byId('gen-progress').focus();

        list.reduce(function (previous, topic, i) {
            return previous.then(function () {
                byId('gen-state').textContent = 'Writing post ' + (i + 1) + ' of ' + count;
                return post('/content/api/generate-one', { topic: topic, language: fields.language, style: fields.style });
            }).then(function (data) {
                if (data.error) {
                    throw new Error(data.error);
                }
                addResult(data.post, data.index);
            }).catch(function (error) {
                failed++;
                log('"' + topic + '" failed: ' + error.message);
            }).then(function () {
                byId('gen-bar').value = i + 1;
            });
        }, post('/content/api/reset-preview', {}).catch(function () {})).then(function () {
            byId('gen-state').textContent = (count - failed) + ' of ' + count + ' posts written. Nothing is published until you save it.';
        });
    });
})();
