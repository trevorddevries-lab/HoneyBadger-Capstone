(function () {
    const fleet = document.getElementById('active-hps');
    const tree = document.getElementById('explorer-tree');
    const pathLabel = document.getElementById('explorer-path');
    const errorBox = document.getElementById('explorer-error');
    const title = document.getElementById('explorer-title');
    const overlay = document.getElementById('explorer-popup');
    const viewButtons = [...document.querySelectorAll('.view-btn')];
    let sensor = null, view = 'attacker', session = 0;   // session guards against stale responses
  
    function span(className, text) { const s = document.createElement('span'); s.className = className; s.textContent = text; return s; }
    function formatSize(bytes) {
      if (bytes < 1024) return bytes + ' B';
      if (bytes < 1048576) return (bytes / 1024).toFixed(1) + ' KB';
      return (bytes / 1048576).toFixed(1) + ' MB';
    }
  
    function setView(next) {
      view = next;
      viewButtons.forEach(button => {
        const on = button.dataset.view === view;
        button.classList.toggle('active', on);
        button.setAttribute('aria-pressed', String(on));
      });
    }
  
    async function fetchDir(path) {
      const url = `/api/hps/${encodeURIComponent(sensor)}/files?view=${view}` + (path ? `&path=${encodeURIComponent(path)}` : '');
      const response = await fetch(url);
      const data = await response.json().catch(() => ({}));
      if (!response.ok) throw new Error(data.error || 'Unable to read directory.');
      return data;
    }
  
    // Returns true if the directory loaded, so a failed folder can be retried by clicking it again
    async function renderInto(container, path) {
      const mine = session;
      errorBox.textContent = '';
      container.replaceChildren(span('tree-empty', 'Loading...'));
      try {
        const data = await fetchDir(path);
        if (mine !== session) return false;
        if (!path) pathLabel.textContent = data.path;
        container.replaceChildren();
        if (!data.entries.length) container.appendChild(span('tree-empty', 'Empty directory.'));
        data.entries.forEach(entry => container.appendChild(makeItem(entry)));
        if (data.truncated) container.appendChild(span('tree-empty', 'Showing the first 500 entries.'));
        return true;
      } catch (error) {
        if (mine !== session) return false;
        container.replaceChildren();
        errorBox.textContent = error.message;
        return false;
      }
    }
  
    function makeItem(entry) {
      const item = document.createElement('div');
      item.className = 'tree-item';
      const row = document.createElement('button');
      row.type = 'button';
      row.className = 'tree-row ' + entry.type;
      row.append(
        span('tree-caret', entry.type === 'dir' ? '▸' : ''),
        span('tree-icon', entry.type === 'dir' ? '[/]' : entry.type === 'link' ? '[~]' : '[ ]'),
        span('tree-name', entry.target ? `${entry.name} → ${entry.target}` : entry.name),
        span('tree-meta', entry.type === 'dir' ? '' : formatSize(entry.size)),
        span('tree-meta', entry.modified ? new Date(entry.modified * 1000).toLocaleString([], { hour12: false }) : '')
      );
      item.appendChild(row);
  
      if (entry.type === 'dir') {
        const children = document.createElement('div');
        children.className = 'tree-children';
        children.hidden = true;
        item.appendChild(children);
        let loaded = false;
        row.setAttribute('aria-expanded', 'false');
        row.addEventListener('click', async () => {
          const open = children.hidden;
          children.hidden = !open;
          row.setAttribute('aria-expanded', String(open));
          row.firstChild.textContent = open ? '▾' : '▸';
          pathLabel.textContent = entry.path;
          if (open && !loaded) loaded = await renderInto(children, entry.path);
        });
      } else {
        row.addEventListener('click', () => { pathLabel.textContent = entry.path; });
      }
      return item;
    }
  
    function load() {
      session++;
      pathLabel.textContent = '';
      errorBox.textContent = '';
      tree.replaceChildren();
      renderInto(tree, null);
    }
  
    function openFor(row) {
      if (!row.dataset.sensor) return;
      sensor = row.dataset.sensor;
      title.textContent = sensor;
      setView('attacker');
      tree.replaceChildren();
      openModal('explorer-popup');      // from Main.js: focus, Esc and focus trap included
      load();
    }
  
    viewButtons.forEach(button => button.addEventListener('click', () => {
      if (button.dataset.view === view) return;
      setView(button.dataset.view);
      load();
    }));
    overlay.addEventListener('click', event => { if (event.target === overlay) closeModal('explorer-popup'); });
    fleet.addEventListener('click', event => {
      if (event.target.closest('button')) return;   // leave the Remove button alone
      const row = event.target.closest('tr.sensor-row');
      if (row) openFor(row);
    });
    fleet.addEventListener('keydown', event => {
      if ((event.key === 'Enter' || event.key === ' ') && event.target.matches('tr.sensor-row')) {
        event.preventDefault();
        openFor(event.target);
      }
    });
  })();