let books = [], filter = 'All';
const $ = s => document.querySelector(s);
let csrf = null, currentUser = null, linkToken = null, adminPage = 1, adminQuery = '';
let adminLoad = 0, navigation = 0;

function signedOut() {
    csrf = null;
    currentUser = null;
    books = [];
    render();
    $('#admin-panel').hidden = true;
    $('#admin-toggle').hidden = true;
    $('#admin-users').replaceChildren();
    $('#admin-audit').replaceChildren();
    $('#admin-password').value = '';
    $('#admin-confirm-username').value = '';
    $('#admin-message').textContent = '';
    adminPage = 1;
    adminQuery = '';
    $('#admin-search').value = '';
    $('#admin-total').textContent = '';
    $('#mail-status').textContent = '';
    $('#admin-page').textContent = '';
    showAuth('login');
    $('.shelf').hidden = true;
    $('#auth').hidden = false;
    $('#logout').hidden = true;
    $('#account').textContent = '';
    $('dialog').close();
}

async function requestApi(path, method = 'GET', data) {
    let response;
    try {
        response = await fetch('/api' + path, {
            method, credentials: 'same-origin',
            headers: {
                'Content-Type': 'application/json',
                'X-Margin-Request': '1', ...(csrf ? {'X-CSRF-Token': csrf} : {})
            },
            body: data ? JSON.stringify(data) : undefined
        });
    } catch {
        throw new Error('Could not connect. Check your connection and try again.');
    }
    const result = await response.json().catch(() => ({}));
    if (response.status === 401 && csrf && path !== '/auth/login') signedOut();
    if (!response.ok) throw new Error(result.error || 'Request failed. Please try again.');
    return result;
}

const api = (path = '', method = 'GET', data) => requestApi('/books' + path, method, data);

async function signedIn(user) {
    csrf = user.csrf;
    currentUser = user;
    $('#admin-confirm-username').value = user.username;
    $('#admin-toggle').hidden = !user.is_admin;
    $('#admin-panel').hidden = true;
    $('#admin-toggle').textContent = 'Admin';
    $('#account').textContent = user.username;
    $('#auth').hidden = true;
    $('.shelf').hidden = false;
    $('#logout').hidden = false;
    filter = 'All';
    $('#search').value = '';
    document.querySelectorAll('[data-filter]').forEach(b => b.classList.toggle('active', b.dataset.filter === filter));
    try {
        await load();
        $('#message').textContent = '';
    } catch (e) {
        $('#message').textContent = e.message;
    }
}

$('#login-form').onsubmit = async e => {
    e.preventDefault();
    const button = e.submitter || e.target.querySelector('[type="submit"]');
    button.disabled = true;
    $('#auth-error').textContent = '';
    try {
        const user = await requestApi('/auth/login', 'POST', Object.fromEntries(new FormData(e.target)));
        e.target.reset();
        await signedIn(user);
    } catch (e) {
        $('#auth-error').textContent = e.message;
    } finally {
        button.disabled = false;
    }
};
$('#logout').onclick = async () => {
    $('#logout').disabled = true;
    try {
        await requestApi('/auth/logout', 'POST', {});
        signedOut();
    } catch (e) {
        $('#message').textContent = e.message;
    } finally {
        $('#logout').disabled = false;
    }
};

function render() {
    $('#count').textContent = books.length;
    const finished = books.filter(b => b.status === 'Finished').length;
    $('#stats').textContent = `${books.length} ${books.length === 1 ? 'book' : 'books'} collected · ${finished} ${finished === 1 ? 'story' : 'stories'} finished`;
    const visible = books.filter(b => (filter === 'All' || b.status === filter) && `${b.title} ${b.author}`.toLowerCase().includes($('#search').value.toLowerCase()));
    $('#books').replaceChildren();
    if (!visible.length) {
        const p = document.createElement('p');
        p.className = 'empty';
        p.textContent = books.length ? 'No books match this view.' : 'Your next chapter starts here. Add your first book.';
        $('#books').append(p);
    }
    for (const book of visible) {
        const card = document.createElement('article');
        card.className = 'book';
        const cover = document.createElement('div');
        cover.className = 'cover';
        cover.textContent = book.title.slice(0, 1).toUpperCase();
        cover.setAttribute('aria-hidden', 'true');
        const title = document.createElement('h3');
        title.textContent = book.title;
        const author = document.createElement('p');
        author.textContent = book.author;
        const select = document.createElement('select');
        select.id = `status-${book.id}`;
        select.name = 'status';
        select.setAttribute('aria-label', `Reading status for ${book.title}`);
        for (const status of ['Want to read', 'Reading', 'Finished']) select.add(new Option(status, status, false, status === book.status));
        select.onchange = () => change(() => api('/' + book.id, 'PATCH', {status: select.value}));
        const remove = document.createElement('button');
        remove.className = 'remove';
        remove.textContent = '×';
        remove.setAttribute('aria-label', `Remove ${book.title}`);
        remove.onclick = () => {
            if (confirm(`Remove “${book.title}” from your shelf?`)) change(() => api('/' + book.id, 'DELETE'));
        };
        card.append(cover, title, author, select, remove);
        $('#books').append(card);
    }
}

async function load() {
    const session = csrf;
    const result = await api();
    if (session !== csrf) return;
    books = result;
    render();
}

async function change(action) {
    try {
        await action();
        await load();
        $('#message').textContent = '';
    } catch (e) {
        $('#message').textContent = e.message;
        render();
    }
}

$('#add').onclick = () => $('dialog').showModal();
$('#cancel').onclick = () => $('dialog').close();
$('#form').onsubmit = async e => {
    e.preventDefault();
    const button = e.submitter || e.target.querySelector('[type="submit"]');
    button.disabled = true;
    try {
        await api('', 'POST', Object.fromEntries(new FormData(e.target)));
        $('dialog').close();
        e.target.reset();
        $('#form-error').textContent = '';
        await load();
    } catch (e) {
        $('#form-error').textContent = e.message;
    } finally {
        button.disabled = false;
    }
};
$('.filters').onclick = e => {
    if (!e.target.dataset.filter) return;
    filter = e.target.dataset.filter;
    document.querySelectorAll('[data-filter]').forEach(b => b.classList.toggle('active', b.dataset.filter === filter));
    render();
};
$('#search').oninput = render;

const authViews = {
    login: ['A shelf of your own.', 'Sign in to your private bookshelf.'],
    signup: ['Start your next chapter.', 'Enter your username and email. Follow the email link to choose your password.'],
    forgot: ['Find your way back.', 'Enter your email for a single-use password reset link.'],
    resend: ['Check your inbox.', 'Request a fresh verification link for an unverified account.'],
    verify: ['One last step.', 'Choose your password to verify your email and finish creating your account.'],
    reset: ['A fresh start.', 'Choose a new password. This will sign out all existing sessions.']
};

function showAuth(mode) {
    const view = authViews[mode] || authViews.login;
    $('#auth-title').textContent = view[0];
    $('#auth-description').textContent = view[1];
    document.querySelectorAll('.auth-form').forEach(form => {
        form.hidden = form.dataset.mode !== mode;
        if (form.hidden) form.reset();
    });
    $('#auth-message').textContent = '';
    $('#auth-error').textContent = '';
    if (!['verify', 'reset'].includes(mode)) linkToken = null;
}

$('.auth-links').onclick = event => {
    if (event.target.dataset.authMode) showAuth(event.target.dataset.authMode);
};

function authForm(selector, endpoint, isLink = false) {
    $(selector).onsubmit = async event => {
        event.preventDefault();
        const form = event.target, button = event.submitter || form.querySelector('[type="submit"]');
        const data = Object.fromEntries(new FormData(form));
        $('#auth-error').textContent = '';
        $('#auth-message').textContent = '';
        if ('confirm' in data && data.password !== data.confirm) {
            $('#auth-error').textContent = 'Passwords do not match.';
            return;
        }
        delete data.confirm;
        if (isLink) {
            if (!linkToken) {
                $('#auth-error').textContent = 'Open the link from your email again, or request a new one.';
                return;
            }
            data.token = linkToken;
        }
        button.disabled = true;
        try {
            const result = await requestApi(endpoint, 'POST', data);
            form.reset();
            if (isLink) {
                signedOut();
                showAuth('login');
            }
            $('#auth-message').textContent = result.message;
        } catch (error) {
            $('#auth-error').textContent = error.message;
        } finally {
            button.disabled = false;
        }
    };
}

authForm('#signup-form', '/auth/signup');
authForm('#forgot-form', '/auth/forgot-password');
authForm('#resend-form', '/auth/resend-verification');
authForm('#verify-form', '/auth/verify-email', true);
authForm('#reset-form', '/auth/reset-password', true);

$('#admin-toggle').onclick = async () => {
    const opening = $('#admin-panel').hidden;
    $('#admin-panel').hidden = !opening;
    $('.shelf').hidden = opening;
    $('#admin-toggle').textContent = opening ? 'My shelf' : 'Admin';
    $('#admin-password').value = '';
    if (opening) await loadAdmin(); else await load().catch(error => {
        $('#message').textContent = error.message;
    });
};

async function loadAdmin() {
    const session = csrf, version = ++adminLoad;
    try {
        const [result, audit, mail] = await Promise.all([
            requestApi(`/admin/users?page=${adminPage}&q=${encodeURIComponent(adminQuery)}`),
            requestApi('/admin/audit'), requestApi('/admin/mail')
        ]);
        if (session !== csrf || !currentUser?.is_admin || version !== adminLoad) return;
        $('#admin-users').replaceChildren();
        $('#admin-total').textContent = `${result.total} accounts`;
        $('#admin-page').textContent = `Page ${result.page}`;
        $('#admin-prev').disabled = adminPage <= 1;
        $('#admin-next').disabled = adminPage * 50 >= result.total;
        for (const user of result.users) {
            const card = document.createElement('article');
            card.className = 'admin-user';
            const title = document.createElement('h3');
            title.textContent = user.username;
            const details = document.createElement('p');
            details.textContent = `${user.email || 'No recovery email'} · ${user.email_verified ? 'Verified' : 'Unverified'} · ${user.is_admin ? 'Administrator' : 'Member'} · ${user.disabled ? 'Disabled' : 'Active'} · ${user.book_count} books`;
            const actions = document.createElement('div');
            actions.className = 'admin-actions';
            const options = [
                [user.disabled ? 'enable' : 'disable', user.disabled ? 'Enable' : 'Disable'],
                [user.is_admin ? 'revoke-admin' : 'grant-admin', user.is_admin ? 'Remove admin' : 'Make admin'],
                ['revoke-sessions', 'Revoke sessions'],
                [user.email_verified ? 'send-reset' : 'send-verification', user.email_verified ? 'Send password reset' : 'Send verification']
            ];
            for (const [action, label] of options) {
                const button = document.createElement('button');
                button.textContent = label;
                button.disabled = (user.username === currentUser.username && ['disable', 'revoke-admin'].includes(action)) || (action === 'grant-admin' && (user.disabled || !user.email_verified)) || (action.startsWith('send-') && (!user.email || user.disabled));
                button.onclick = () => adminAction(`/admin/users/${user.id}`, {action}, `${label} for ${user.username}?`);
                actions.append(button);
            }
            card.append(title, details, actions);
            $('#admin-users').append(card);
        }
        $('#mail-status').textContent = `${mail.queued} queued · ${mail.retrying} retrying · ${mail.failed} failed. Failed emails can be retried until their links expire.`;
        $('#admin-audit').replaceChildren();
        for (const event of audit.events) {
            const item = document.createElement('li');
            item.textContent = `${new Date(event.created * 1000).toLocaleString()} — ${event.actor || 'System / operator'}: ${event.action}${event.target ? ' · ' + event.target : ''}`;
            $('#admin-audit').append(item);
        }
    } catch (error) {
        $('#admin-message').textContent = error.message;
    }
}

let adminBusy = false;

async function adminAction(path, data, confirmation) {
    if (adminBusy) return;
    const password = $('#admin-password').value;
    if (!password) {
        $('#admin-message').textContent = 'Enter your current password to confirm this change.';
        $('#admin-password').focus();
        return;
    }
    if (!confirm(confirmation)) return;
    adminBusy = true;
    $('#admin-password').value = '';
    try {
        const result = await requestApi(path, 'POST', {...data, password});
        $('#admin-message').textContent = result.message;
        await loadAdmin();
    } catch (error) {
        $('#admin-message').textContent = error.message;
    } finally {
        adminBusy = false;
    }
}

$('#admin-confirm-form').onsubmit = event => {
    event.preventDefault();
    $('#admin-message').textContent = 'Choose an account action to confirm your change.';
};
$('#admin-search-form').onsubmit = event => {
    event.preventDefault();
    adminPage = 1;
    adminQuery = $('#admin-search').value;
    loadAdmin();
};
$('#admin-prev').onclick = () => {
    if (adminPage > 1) {
        adminPage--;
        loadAdmin();
    }
};
$('#admin-next').onclick = () => {
    adminPage++;
    loadAdmin();
};
$('#admin-refresh').onclick = loadAdmin;
$('#retry-mail').onclick = () => adminAction('/admin/mail/retry', {}, 'Retry failed email deliveries?');

async function boot() {
    const version = ++navigation;
    const fragment = new URLSearchParams(location.hash.slice(1));
    const mode = fragment.has('verify') ? 'verify' : fragment.has('reset') ? 'reset' : null;
    if (location.hash) history.replaceState(null, '', location.pathname);
    if (mode) {
        signedOut();
        showAuth(mode);
        linkToken = fragment.get(mode);
        return;
    }
    try {
        const user = await requestApi('/auth/me');
        if (version === navigation) await signedIn(user);
    } catch (error) {
        if (version !== navigation) return;
        signedOut();
        if (error.message !== 'Please sign in.') $('#auth-error').textContent = error.message;
    }
}

boot();
window.addEventListener('hashchange', boot);
