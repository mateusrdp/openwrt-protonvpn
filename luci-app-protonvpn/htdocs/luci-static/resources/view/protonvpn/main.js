'use strict';
'require view';
'require fs';
'require ui';
'require uci';
'require rpc';
'require dom';

/*
 * LuCI > Network > Proton VPN - front end for /usr/sbin/protonvpn, with
 * wgswitch doing the connecting (servers are wgswitch profiles named
 * protonvpn.<id>).
 *
 * The password only ever travels inside the luci.protonvpn ubus call (rpcd
 * ucode plugin), which writes it to the helper's stdin: it's never on a
 * command line, in a file or in uci, and this page forgets it after signing
 * in. Long jobs (key rotation, list refresh, connects, tests) run in the
 * background; the page follows them until they're done, then stops polling.
 */

const HELPER = '/usr/sbin/protonvpn';
const WGSWITCH = '/usr/sbin/wgswitch';
const PREFIX = 'protonvpn.';
/* Proton's Features bits, as the helper keeps them */
const SECURE_CORE = 1, TOR = 2, P2P = 4, IPV6 = 16;

const callLogin = rpc.declare({ object: 'luci.protonvpn', method: 'login',
	params: [ 'username', 'password', 'hv_token', 'hv_type' ] });
const callTwofa = rpc.declare({ object: 'luci.protonvpn', method: 'twofa', params: [ 'code' ] });
const callServers = rpc.declare({ object: 'luci.protonvpn', method: 'servers' });

/* The server list, names unpacked ("AU#200 201" -> AU#200, AU#201). An error
 * is shown on the page rather than leaving it waiting. */
function loadServers() {
	return callServers().then(function(r) {
		if (r.missing) return null;
		const listing = JSON.parse(r.data);
		listing.machines.forEach(function(m) {
			let prefix = null;
			m.names = m.names.split(' ').map(function(n) {
				if (prefix && /^[0-9]+$/.test(n)) return prefix + '#' + n;
				const i = n.indexOf('#');
				prefix = i >= 0 ? n.substr(0, i) : null;
				return n;
			});
		});
		return listing;
	}).catch(function(e) { return { error: e.message || String(e) }; });
}

/* Save, and apply only if something changed: rpcd answers an empty apply
 * with an error (ubus code 5). */
function saveAndApply() {
	return uci.save().then(function() { return uci.changes(); }).then(function(c) {
		return (c && c.protonvpn && c.protonvpn.length) ? uci.apply() : null;
	});
}

/* One apply at a time: rpcd refuses an apply while the previous one waits
 * for its confirmation (ubus code 6), e.g. when stars are clicked quickly.
 * Callers that arrive meanwhile share the next apply, which saves
 * everything changed by then. */
let running = Promise.resolve(), queued = null;
function commit() {
	if (!queued)
		queued = running.catch(function() {}).then(function() {
			queued = null;
			running = saveAndApply();
			return running;
		});
	return queued;
}

function exec(cmd, args) {
	return fs.exec(cmd, args).then(function(res) {
		let out = null;
		try { out = JSON.parse((res.stdout || '').trim().split('\n').pop()); } catch (e) {}
		if (res.code !== 0)
			throw new Error((out && out.error) || ((res.stderr || '') + (res.stdout || '')).trim()
				|| _('%s exited with code %d').format(cmd, res.code));
		return out;
	});
}

function notifyError(err) {
	ui.addNotification(null, E('p', {}, [ err.message || String(err) ]), 'danger');
}

/* Cached: the list asks for a country name per server on every redraw. */
const countryNames = {};
let regionNames = null;
function countryName(code) {
	if (!(code in countryNames)) {
		try {
			regionNames = regionNames || new Intl.DisplayNames([ navigator.language || 'en' ], { type: 'region' });
			countryNames[code] = regionNames.of(code);
		}
		catch (e) { countryNames[code] = code; }
	}
	return countryNames[code];
}

function badge(text, title) {
	return E('span', { 'class': 'label', 'title': title || '', 'style': 'margin-left:.3em' }, text);
}

/* Natural order for "City" then "AU#9" before "AU#10". */
function natural(a, b) {
	return a.localeCompare(b, undefined, { numeric: true, sensitivity: 'base' });
}

return view.extend({
	load: function() {
		return Promise.all([
			exec(HELPER, [ 'status' ]).catch(function(e) { return { error: e.message }; }),
			loadServers(),
			exec(WGSWITCH, [ 'status', '--json' ]).catch(function() { return {}; }),
			exec(WGSWITCH, [ 'results', '--json' ]).catch(function() { return []; }),
			uci.load('protonvpn')
		]);
	},

	render: function(data) {
		this.accountNode = E('div');
		this.optionsNode = E('div');
		this.serversNode = E('div');
		this.filter = '';
		this.open = {};
		this.apply(data);
		return E([], [
			E('h2', {}, _('Proton VPN')),
			E('div', { 'class': 'cbi-map-descr' }, _('Your Proton VPN account and servers. Connecting, server tests, health checks and the kill switch are handled by <a href="%s">VPN</a> (wgswitch).').format(L.url('admin/network/vpn'))),
			this.accountNode, this.optionsNode, this.serversNode
		]);
	},

	apply: function(d) {
		this.status = d[0] || {};
		this.listing = d[1];
		this.wgs = d[2] || {};
		this.results = {};
		(d[3] || []).forEach(L.bind(function(r) { this.results[r.name] = r; }, this));
		dom.content(this.accountNode, this.renderAccount());
		dom.content(this.optionsNode, this.renderOptions());
		dom.content(this.serversNode, this.renderServers());
	},

	refresh: function() {
		return this.load().then(L.bind(function(d) { this.apply(d); return d; }, this));
	},

	/* Follow a background job every 3 s until it, and wgswitch, are idle. */
	follow: function() {
		const self = this;
		let n = 0;
		if (self.following) return;
		self.following = true;
		const tick = function() {
			self.refresh().then(function(d) {
				const job = (d[0] || {}).job || {}, wgs = d[2] || {};
				const busy = job.state === 'running' || wgs.busy ||
					(wgs.test && wgs.test.split(' ')[0] !== 'done');
				if (busy && ++n < 100) window.setTimeout(tick, 3000);
				else self.following = false;
			}).catch(function() { self.following = false; });
		};
		window.setTimeout(tick, 1500);
	},

	/* ------------------------------------------------------------- account */

	renderAccount: function() {
		const st = this.status;
		if (st.error)
			return E('div', { 'class': 'alert-message danger' }, st.error);
		const job = st.job || {};
		const jobNote = job.state === 'running' ? E('p', {}, E('em', {}, _('Working: %s').format(job.message || job.job)))
			: job.state === 'failed' ? E('div', { 'class': 'alert-message warning' }, _('Last %s failed: %s').format(job.job, job.message))
			: '';

		if (!st.signed_in) {
			const user = E('input', { 'class': 'cbi-input-text', 'type': 'text', 'autocomplete': 'username',
				'value': st.username || uci.get('protonvpn', 'main', 'username') || '' });
			const pass = E('input', { 'class': 'cbi-input-password', 'type': 'password', 'autocomplete': 'current-password' });
			return E('div', { 'class': 'cbi-section' }, [
				E('h3', {}, _('Sign in')),
				E('p', {}, _('Your password is only used to sign in and is never stored on the router. Proton accounts with an authenticator app (TOTP) for 2FA work; security-key-only accounts can\'t sign in from a router.')),
				E('div', { 'class': 'cbi-value' }, [ E('label', { 'class': 'cbi-value-title' }, _('Username')),
					E('div', { 'class': 'cbi-value-field' }, user) ]),
				E('div', { 'class': 'cbi-value' }, [ E('label', { 'class': 'cbi-value-title' }, _('Password')),
					E('div', { 'class': 'cbi-value-field' }, pass) ]),
				E('button', { 'class': 'btn cbi-button cbi-button-apply', 'click': ui.createHandlerFn(this, function() {
					return this.signIn(user.value.trim(), pass.value, null).finally(function() { pass.value = ''; });
				}) }, _('Sign in')),
				jobNote
			]);
		}

		const cert = st.certificate || {};
		const certText = !cert.present ? _('not created yet')
			: !cert.matches_settings ? _('being updated to the current options')
			: _('valid until %s').format(new Date(cert.expires * 1000).toLocaleDateString());
		return E('div', { 'class': 'cbi-section' }, [
			E('h3', {}, _('Account')),
			E('table', { 'class': 'table' }, [
				E('tr', { 'class': 'tr' }, [ E('td', { 'class': 'td left', 'width': '33%' }, _('Signed in as')),
					E('td', { 'class': 'td left' }, '%s%s'.format(st.username, st.plan ? ' (' + st.plan + ')' : '')) ]),
				E('tr', { 'class': 'tr' }, [ E('td', { 'class': 'td left' }, _('WireGuard certificate')),
					E('td', { 'class': 'td left' }, certText) ]),
				E('tr', { 'class': 'tr' }, [ E('td', { 'class': 'td left' }, _('Server list')),
					E('td', { 'class': 'td left' }, st.servers && st.servers.updated
						? _('%d servers (%d shown), updated %s').format(st.servers.machines, st.servers.shown,
							new Date(st.servers.updated * 1000).toLocaleString())
						: _('not loaded yet')) ])
			]),
			jobNote,
			E('div', { 'class': 'right' }, [
				E('button', { 'class': 'btn cbi-button', 'click': ui.createHandlerFn(this, 'runJob', [ 'servers', '--bg' ], _('Refreshing the server list…')) }, _('Refresh servers')), ' ',
				E('button', { 'class': 'btn cbi-button', 'click': ui.createHandlerFn(this, 'confirm', _('Sign out'),
					_('The router stops talking to your Proton account. The VPN keeps working with the current key until you sign in again.'), [ 'logout' ]) }, _('Sign out')), ' ',
				E('button', { 'class': 'btn cbi-button cbi-button-negative', 'click': ui.createHandlerFn(this, 'confirm', _('Remove from account'),
					_('Signs out, revokes this router\'s WireGuard configuration in your Proton account and deletes its key. The VPN stops working until you sign in again.'), [ 'reset' ]) }, _('Remove from account'))
			])
		]);
	},

	signIn: function(username, password, hv) {
		const self = this;
		if (!username || !password) {
			notifyError(new Error(_('Enter your username and password.')));
			return Promise.resolve();
		}
		return callLogin(username, password, hv ? hv.token : '', hv ? hv.type : '').then(function(r) {
			if (r.error) throw new Error(r.error);
			if (r.need === '2fa') return self.askTwofa(username);
			if (r.need === 'verification') return self.askVerification(username, password, r);
			return self.signedIn(username);
		}).catch(notifyError);
	},

	askTwofa: function(username) {
		const self = this;
		const code = E('input', { 'class': 'cbi-input-text', 'inputmode': 'numeric', 'autocomplete': 'one-time-code', 'maxlength': 8 });
		ui.showModal(_('Two-factor authentication'), [
			E('p', {}, _('Enter the code from your authenticator app.')), code,
			E('div', { 'class': 'right' }, [
				E('button', { 'class': 'btn', 'click': ui.hideModal }, _('Cancel')), ' ',
				E('button', { 'class': 'btn cbi-button-apply', 'click': ui.createHandlerFn(self, function() {
					return callTwofa(code.value.trim()).then(function(r) {
						if (r.error) throw new Error(r.error);
						ui.hideModal();
						return self.signedIn(username);
					}).catch(notifyError);
				}) }, _('Verify'))
			])
		]);
		code.focus();
	},

	/* Proton's human verification: complete the page in another tab, then
	 * the same request is retried with its token. The password stays in this
	 * closure only for the retry. */
	askVerification: function(username, password, r) {
		const self = this;
		ui.showModal(_('Verification needed'), [
			E('p', {}, _('Proton wants to check that this sign-in is from a person. Open the page, complete it, then come back and press Continue.')),
			E('p', {}, E('a', { 'href': r.url, 'target': '_blank', 'rel': 'noopener noreferrer' }, _('Open Proton\'s verification page'))),
			E('div', { 'class': 'right' }, [
				E('button', { 'class': 'btn', 'click': ui.hideModal }, _('Cancel')), ' ',
				E('button', { 'class': 'btn cbi-button-apply', 'click': ui.createHandlerFn(self, function() {
					ui.hideModal();
					return self.signIn(username, password, { token: r.token, type: r.type });
				}) }, _('Continue'))
			])
		]);
	},

	signedIn: function(username) {
		uci.set('protonvpn', 'main', 'username', username);
		return commit().catch(notifyError).then(L.bind(function() {
			ui.addTimeLimitedNotification(null, E('p', {}, _('Signed in. Creating this router\'s WireGuard key and loading the servers…')), 5000, 'info');
			return exec(HELPER, [ 'servers' ]).catch(notifyError)
				.then(function() { return exec(HELPER, [ 'apply', '--bg' ]); })
				.then(L.bind(this.follow, this)).catch(notifyError);
		}, this));
	},

	confirm: function(title, text, args) {
		const self = this;
		ui.showModal(title, [
			E('p', {}, text),
			E('div', { 'class': 'right' }, [
				E('button', { 'class': 'btn', 'click': ui.hideModal }, _('Cancel')), ' ',
				E('button', { 'class': 'btn cbi-button-negative', 'click': ui.createHandlerFn(self, function() {
					ui.hideModal();
					return exec(HELPER, args).then(L.bind(self.refresh, self)).catch(notifyError);
				}) }, title)
			])
		]);
	},

	runJob: function(args, msg) {
		return exec(HELPER, args).then(L.bind(function() {
			ui.addTimeLimitedNotification(null, E('p', {}, msg), 4000, 'info');
			this.follow();
		}, this)).catch(notifyError);
	},

	/* ------------------------------------------------------------- options */

	renderOptions: function() {
		if (!this.status.signed_in) return '';
		const free = !!this.status.free;
		const get = function(o, d) { return uci.get('protonvpn', 'main', o) || d; };
		const ns = E('select', { 'class': 'cbi-input-select', 'disabled': free ? true : null }, [
			E('option', { 'value': '0' }, _('Off')),
			E('option', { 'value': '1' }, _('Block malware')),
			E('option', { 'value': '2' }, _('Block malware, ads and trackers'))
		]);
		ns.value = get('netshield', '0');
		const box = function(o, d) {
			return E('input', { 'type': 'checkbox', 'checked': get(o, d) === '1' ? true : null,
				'disabled': free && o !== 'accelerator' ? true : null });
		};
		const nat = box('moderate_nat', '0'), pmp = box('nat_pmp', '0'), acc = box('accelerator', '1');
		/* Proton forbids Moderate NAT with NAT-PMP; the API doesn't enforce it. */
		nat.addEventListener('change', function() { if (nat.checked) pmp.checked = false; });
		pmp.addEventListener('change', function() { if (pmp.checked) nat.checked = false; });
		const row = function(title, field, help) {
			return E('div', { 'class': 'cbi-value' }, [ E('label', { 'class': 'cbi-value-title' }, title),
				E('div', { 'class': 'cbi-value-field' }, [ field, help ? E('div', { 'class': 'cbi-value-description' }, help) : '' ]) ]);
		};
		return E('div', { 'class': 'cbi-section' }, [
			E('h3', {}, _('Options')),
			E('p', {}, free ? _('On the free plan, VPN Accelerator is the only option.')
				: _('As on Proton\'s WireGuard download page. Proton\'s servers apply options per key, so applying a change creates a new key and reconnects (about half a minute).')),
			row(_('NetShield'), ns),
			row(_('Moderate NAT'), nat, _('For games and peer-to-peer calls. Not with NAT-PMP.')),
			row(_('NAT-PMP (port forwarding)'), pmp, _('Works on P2P servers. Not with Moderate NAT.')),
			row(_('VPN Accelerator'), acc),
			E('div', { 'class': 'right' }, E('button', { 'class': 'btn cbi-button cbi-button-apply',
				'click': ui.createHandlerFn(this, function() {
					uci.set('protonvpn', 'main', 'netshield', ns.value);
					uci.set('protonvpn', 'main', 'moderate_nat', nat.checked ? '1' : '0');
					uci.set('protonvpn', 'main', 'nat_pmp', pmp.checked ? '1' : '0');
					uci.set('protonvpn', 'main', 'accelerator', acc.checked ? '1' : '0');
					return commit()
						.then(L.bind(this.runJob, this, [ 'apply', '--bg' ], _('Applying the options…')))
						.catch(notifyError);
				}) }, _('Apply options')))
		]);
	},

	/* ------------------------------------------------------------- servers */

	favourites: function() {
		const f = uci.get('protonvpn', 'main', 'favourite');
		return Array.isArray(f) ? f : (f ? [ f ] : []);
	},

	toggleFavourite: function(id) {
		const fav = this.favourites();
		const i = fav.indexOf(id);
		if (i >= 0) fav.splice(i, 1); else fav.push(id);
		uci.set('protonvpn', 'main', 'favourite', fav.length ? fav : null);
		return commit()
			.then(L.bind(function() { dom.content(this.serversNode, this.renderServers()); }, this))
			.catch(notifyError);
	},

	/* The country selection is a setting; the router rebuilds the list it
	 * serves from its last download, so this needs no call to Proton. */
	setCountries: function(values) {
		uci.set('protonvpn', 'main', 'country', values.length ? values : null);
		return commit().then(function() { return exec(HELPER, [ 'servers', '--cached' ]); })
			.then(L.bind(this.refresh, this)).catch(notifyError);
	},

	/* LuCI multi-select; onChange runs once, when the list closes, and only
	 * if the selection changed. */
	picker: function(selected, choices, order, placeholder, onChange) {
		const widget = new ui.Dropdown(selected.slice(), choices, { multiple: true, sort: order, display_items: 6,
			select_placeholder: placeholder });
		const node = widget.render();
		const key = function(v) { return v.slice().sort().join('\n'); };
		node.addEventListener('cbi-dropdown-close', function() {
			const now = widget.getValue() || [];
			if (key(now) !== key(selected))
				onChange(now);
		});
		return node;
	},

	countryPicker: function() {
		const counts = this.listing.countries || {};
		const codes = Object.keys(counts).sort(function(a, b) { return natural(countryName(a), countryName(b)); });
		const choices = {};
		codes.forEach(function(cc) { choices[cc] = '%s (%d)'.format(countryName(cc), counts[cc]); });
		return this.picker(this.listing.selected || [], choices, codes, _('All countries'), L.bind(this.setCountries, this));
	},

	/* Saved like the countries, but applied here: the page already has every
	 * server of the selected countries. */
	selectedCities: function() {
		const c = uci.get('protonvpn', 'main', 'city');
		return Array.isArray(c) ? c : (c ? [ c ] : []);
	},

	cityPicker: function(cities, multi) {
		const self = this;
		const names = Object.keys(cities).sort(natural);
		const choices = {};
		names.forEach(function(c) { choices[c] = multi ? '%s (%s)'.format(c, countryName(cities[c])) : c; });
		const selected = this.selectedCities().filter(function(c) { return c in cities; });
		return this.picker(selected, choices, names, _('All cities'), function(values) {
			uci.set('protonvpn', 'main', 'city', values.length ? values : null);
			return commit().then(function() { dom.content(self.serversNode, self.renderServers()); }).catch(notifyError);
		});
	},

	wgsQueue: function(args, msg) {
		return exec(WGSWITCH, args).then(L.bind(function() {
			ui.addTimeLimitedNotification(null, E('p', {}, msg), 4000, 'info');
			this.follow();
		}, this)).catch(notifyError);
	},

	renderServers: function() {
		const self = this;
		if (!this.status.signed_in) return '';
		if (this.listing && this.listing.error)
			return E('div', { 'class': 'cbi-section' }, [ E('h3', {}, _('Servers')),
				E('div', { 'class': 'alert-message danger' }, _('Couldn\'t read the server list: %s').format(this.listing.error)) ]);
		if (!this.listing || !this.listing.machines)
			return E('div', { 'class': 'cbi-section' }, [ E('h3', {}, _('Servers')), E('em', {}, _('Loading the server list…')) ]);

		const wgs = this.wgs, fav = this.favourites();
		const busy = !!(wgs.busy || (wgs.test && wgs.test.split(' ')[0] !== 'done'));
		const ready = this.status.certificate && this.status.certificate.present;
		const current = wgs.enabled && String(wgs.profile || '').indexOf(PREFIX) === 0 ? wgs.profile.substr(PREFIX.length) : null;
		const q = this.filter.toLowerCase();
		const byCountry = {}, cities = {}, chosen = {};
		this.listing.machines.forEach(function(m) { cities[m.city] = m.exit_country; });
		/* saved cities outside the selected countries don't filter */
		this.selectedCities().forEach(function(c) { if (c in cities) chosen[c] = true; });
		const anyCity = !Object.keys(chosen).length;
		this.listing.machines.forEach(function(m) {
			/* starred servers stay visible, as with countries */
			if (!anyCity && !chosen[m.city] && fav.indexOf(m.id) < 0) return;
			const hay = [ m.id, m.city, m.state, countryName(m.exit_country), m.exit_country ].concat(m.names).join(' ').toLowerCase();
			if (q && hay.indexOf(q) < 0) return;
			(byCountry[m.exit_country] = byCountry[m.exit_country] || []).push(m);
		});

		/* City, then Proton's Score (lower is better, as its own app ranks
		 * servers; none last), then lower load. Both are averages over the
		 * machine's names, which Proton reports separately. */
		const score = function(m) { return m.score == null ? Infinity : m.score; };
		const order = function(a, b) {
			return natural(a.city, b.city) || (score(a) - score(b)) || (a.load - b.load) || natural(a.names[0], b.names[0]);
		};

		const handshake = function(m) {
			/* the live server can't be handshake-tested (Proton refuses a second
			 * session through the exit in use): show the tunnel's health instead */
			if (m.id === current)
				return E('strong', { 'title': _('Round trip through the tunnel, from wgswitch\'s health check; not a handshake test') },
					wgs.rtt_ms != null ? _('connected, %d ms').format(wgs.rtt_ms) : _('connected'));
			const r = self.results[PREFIX + m.id];
			if (!r) return E('em', {}, '—');
			return r.status === 'ok' ? '%d ms'.format(r.ms)
				: E('span', { 'style': 'color:var(--error-color-high, #c00)' }, _('failed'));
		};

		const row = function(m) {
			const name = PREFIX + m.id;
			const star = fav.indexOf(m.id) >= 0;
			const extra = m.names.length > 1 ? ' +%d'.format(m.names.length - 1) : '';
			const btns = [];
			if (m.id !== current)
				btns.push(E('button', { 'class': 'btn cbi-button cbi-button-apply', 'disabled': (busy || !ready || !m.online) ? true : null,
					'click': ui.createHandlerFn(self, 'wgsQueue', [ 'connect', '--bg', name ], _('Connecting to %s…').format(m.names[0])) }, _('Connect')));
			if (m.id === current)
				btns.push(E('button', { 'class': 'btn cbi-button cbi-button-reset', 'disabled': busy ? true : null,
					'click': ui.createHandlerFn(self, 'wgsQueue', [ 'disconnect', '--bg' ], _('Disconnecting…')) }, _('Disconnect')));
			else
				btns.push(E('button', { 'class': 'btn cbi-button', 'disabled': (busy || !ready) ? true : null,
					'click': ui.createHandlerFn(self, 'wgsQueue', [ 'test', '--bg', name ], _('Testing %s…').format(m.names[0])) }, _('Test')));
			return E('tr', { 'class': 'tr' + (m.id === current ? ' cbi-rowstyle-2' : '') }, [
				E('td', { 'class': 'td' }, E('button', { 'class': 'btn', 'title': star ? _('Unstar') : _('Star: tested by default and used for failover'),
					'click': ui.createHandlerFn(self, 'toggleFavourite', m.id) }, star ? '★' : '☆')),
				E('td', { 'class': 'td', 'title': m.names.join(', ') }, [ m.names[0] + extra,
					m.features & SECURE_CORE ? badge(_('Secure Core via %s').format(m.entry_country), _('Enters in %s').format(countryName(m.entry_country))) : '',
					m.features & IPV6 ? badge('IPv6') : '', m.features & P2P ? badge('P2P') : '', m.features & TOR ? badge('Tor') : '',
					m.online ? '' : badge(_('offline')) ]),
				E('td', { 'class': 'td' }, m.city + (m.state ? ', ' + m.state : '')),
				E('td', { 'class': 'td', 'title': m.load_range ? _('Average %d%%').format(m.load) : null },
					m.load_range ? '%d–%d%%'.format(m.load_range[0], m.load_range[1]) : '%d%%'.format(m.load)),
				E('td', { 'class': 'td', 'title': m.score_range ? _('Average %s').format(m.score.toFixed(2)) : null },
					m.score_range ? '%s–%s'.format(m.score_range[0].toFixed(2), m.score_range[1].toFixed(2))
						: (m.score != null ? m.score.toFixed(2) : '—')),
				E('td', { 'class': 'td' }, handshake(m)),
				E('td', { 'class': 'td cbi-section-actions' }, E('div', {}, btns))
			]);
		};

		const countries = Object.keys(byCountry).sort(function(a, b) { return natural(countryName(a), countryName(b)); });
		const sections = countries.map(function(cc) {
			const list = byCountry[cc].sort(order);
			const head = E('tr', { 'class': 'tr table-titles' }, [ '', _('Server'), _('City'), _('Load'), _('Score'), _('Handshake'), '' ]
				.map(function(t) { return E('th', { 'class': 'th' }, t); }));
			/* collapsed unless opened by hand, filtered or not */
			const det = E('details', { 'open': self.open[cc] ? true : null }, [
				E('summary', { 'style': 'cursor:pointer;padding:.4em 0' }, [
					E('strong', {}, countryName(cc)), ' ', E('small', {}, _('%d servers').format(list.length)), ' ',
					E('button', { 'class': 'btn cbi-button', 'disabled': (busy || !ready) ? true : null,
						'click': ui.createHandlerFn(self, function(ev) {
							ev.preventDefault();
							return self.wgsQueue([ 'test', '--bg' ].concat(list.filter(function(m) { return m.online && m.id !== current; })
								.map(function(m) { return PREFIX + m.id; })), _('Testing %d servers in %s…').format(list.length, countryName(cc)));
						}) }, _('Test all'))
				]),
				E('table', { 'class': 'table cbi-section-table' }, [ head ].concat(list.map(row)))
			]);
			det.addEventListener('toggle', function() { self.open[cc] = det.open; });
			return det;
		});

		const search = E('input', { 'class': 'cbi-input-text', 'type': 'search', 'placeholder': _('Filter by country, city or server'),
			'value': this.filter, 'style': 'width:100%;max-width:30em' });
		search.addEventListener('input', function() {
			self.filter = search.value;
			window.clearTimeout(self.filterTimer);
			self.filterTimer = window.setTimeout(function() {
				dom.content(self.serversNode, self.renderServers());
				const s = self.serversNode.querySelector('input[type=search]');
				s.focus(); s.setSelectionRange(s.value.length, s.value.length);
			}, 250);
		});

		const multi = (this.listing.selected || []).length !== 1;
		const field = function(title, node) {
			return E('div', { 'class': 'cbi-value' }, [ E('label', { 'class': 'cbi-value-title' }, title),
				E('div', { 'class': 'cbi-value-field' }, node) ]);
		};

		return E('div', { 'class': 'cbi-section' }, [
			E('h3', {}, _('Servers')),
			E('p', {}, _('Servers that share one machine are listed together: they are the same WireGuard endpoint. Star servers to have wgswitch test them by default and fail over to them; starred servers are shown whichever countries are selected. Score: Proton\'s rating for your location, lower is better. Proton reports load and score for each server name; a range means the names on that machine differ, and the list sorts by their average. Which of the machine\'s exits you get is decided by Proton.')),
			ready ? '' : E('div', { 'class': 'alert-message notice' }, _('This router\'s WireGuard key is still being created.')),
			field(_('Countries'), this.countryPicker()),
			field(_('Cities'), this.cityPicker(cities, multi)),
			search,
			countries.length ? E('div', {}, sections) : E('p', {}, E('em', {}, _('No servers match.')))
		]);
	},

	handleSave: null,
	handleSaveApply: null,
	handleReset: null
});
