/* Admin > Updates: what the database says about the release that last ran on it, and the
   schema changes that failed at the last start. Text only: everything from the server goes in
   with textContent. */
(function () {
    'use strict';

    function line(text, color) {
        var p = document.createElement('p');
        p.setAttribute('style', 'margin:0.25rem 0;color:' + color + ';');
        p.textContent = text;
        return p;
    }

    // data: the "schema" part of GET /api/admin/updates/status
    window.renderSchemaNotice = function (data) {
        var grid = document.getElementById('update-cards-grid');
        if (!grid) return;
        var box = document.getElementById('schema-notice');
        if (!box) {
            box = document.createElement('div');
            box.id = 'schema-notice';
            grid.parentNode.insertBefore(box, grid);
        }
        while (box.firstChild) box.removeChild(box.firstChild);
        data = data || {};
        var newer = data.newer_release;
        if (newer && newer.highest) {
            box.appendChild(line('This database was last run by a newer release (' + String(newer.highest) +
                '). Read the \'how to go back\' part of its upgrade notes.', 'var(--accent-yellow,#f59e0b)'));
        }
        var f = data.migration_failures;
        if (f && f.count > 0) {
            var expected = !!data.failures_expected;
            box.appendChild(line(f.count + ' schema change' + (f.count === 1 ? '' : 's') +
                ' failed at the last start' +
                (expected ? ' (expected while this older release runs on a newer database)' : ''),
                expected ? 'var(--accent-yellow,#f59e0b)' : 'var(--accent-red,#ef4444)'));
            var ul = document.createElement('ul');
            ul.setAttribute('style', 'margin:0.25rem 0 1rem 1.25rem;font-size:0.8rem;color:var(--text-secondary);');
            (f.items || []).forEach(function (it) {
                var li = document.createElement('li');
                var where = (it.index !== null && it.index !== undefined) ? 'statement ' + it.index : String(it.step || '');
                li.textContent = where + ': ' + String(it.error || '') + (it.statement ? ' | ' + String(it.statement) : '');
                ul.appendChild(li);
            });
            box.appendChild(ul);
        }
    };
})();
