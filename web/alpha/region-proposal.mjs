// Accept only data fields and additive region declarations produced by the Regions & Scopes master.
export function readRegionProposal(text) {
  if (!text || text.length > 65536) throw new Error('size');
  const rows = new Map(), name = /^[#A-Za-z0-9][#A-Za-z0-9._-]{0,29}$/;
  function add(code, parent, status, title, flood) {
    if (typeof code !== 'string' || typeof parent !== 'string' || code === 'local' || parent === 'local'
        || !name.test(code) || (parent !== '*' && !name.test(parent)) || code === parent || rows.size >= 256)
      throw new Error('region');
    const old = rows.get(code);
    if (old && old.parent !== parent) throw new Error('parent');
    if (!old) rows.set(code, { code, parent, status, title, flood });
  }
  function masterRow(code, title, parent, status, use) {
    if (!['both', 'repeater'].includes(use) || code === '*' || code === 'local') return;
    if (typeof title !== 'string' || title.length > 160) throw new Error('row');
    add(code, parent || '*', ['draft', 'accepted', 'active'].includes(status) ? status : 'unknown', title, null);
  }
  let cli = text.trim();
  let partial = false;
  if (cli.startsWith('scheme\tcode\ttitle\ttype\tparent\tstatus\tuse')) {
    const [header, ...lines] = cli.split(/\r?\n/);
    if (header.split('\t').slice(0, 7).join('\t') !== 'scheme\tcode\ttitle\ttype\tparent\tstatus\tuse') throw new Error('columns');
    for (const line of lines) {
      if (!line.trim()) continue;
      const fields = line.split('\t');
      if (fields.length < 7) throw new Error('columns');
      masterRow(fields[1], fields[2], fields[4], fields[5], fields[6]);
    }
    cli = '';
    partial = true;
  }
  if (cli[0] === '{') {
    const data = JSON.parse(cli), master = data.public ?? data;
    if (typeof master.version !== 'string' || master.version.length > 48 || !/^v?0\.4\./.test(master.version)) throw new Error('version');
    if (master.regions && !Array.isArray(master.regions)) {
      for (const [code, row] of Object.entries(master.regions)) {
        if (row.code !== code) throw new Error('row');
        masterRow(code, row.title, row.parent, row.status, row.use);
      }
      cli = '';
    } else {
      if (master.device !== 'repeater' || typeof master.commands?.cli !== 'string') throw new Error('commands');
      cli = master.commands.cli;
    }
  }
  const allowed = new Set();
  for (const raw of cli.split(/\r?\n/)) {
    const line = raw.trim();
    if (!line) continue;
    const [prefix, action, ...args] = line.split(/\s+/);
    if (prefix !== 'region' || args.length > 32) throw new Error('syntax');
    if (action === 'def' && args.length) {
      args.forEach((code, i) => add(code, i ? args[i - 1] : '*', 'draft', '', false));
    } else if (action === 'put' && (args.length === 1 || args.length === 2)) {
      add(args[0], args[1] || '*', 'draft', '', false);
    } else if (action === 'allowf' && args.length === 1 && (args[0] === '*' || name.test(args[0]))) allowed.add(args[0]);
    else if (action === 'save' && args.length === 0) continue;
    else if (['home', 'default'].includes(action) && args.length === 1 && (name.test(args[0]) || args[0] === '*')) continue;
    else throw new Error('syntax');
  }
  if (!rows.size || [...allowed].some(code => code !== '*' && !rows.has(code))) throw new Error('tree');
  for (const row of rows.values()) {
    if (allowed.has(row.code)) row.flood = true;
    const visited = new Set([row.code]);
    let parent = row.parent;
    while (parent !== '*') {
      if (visited.has(parent)) throw new Error('tree');
      if (!rows.has(parent)) {
        if (partial) break;
        throw new Error('tree');
      }
      visited.add(parent);
      parent = rows.get(parent).parent;
    }
  }
  return [...rows.values()];
}
