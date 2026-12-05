// One step of filling in an identity provider's login page for the user.
//
// The app runs this every second as the body of a function of `args`, in a
// JavaScript world of its own: the page sees its fields change and its
// buttons clicked, but never this code or the arguments. `args` holds:
//
//   hosts     the identity provider hosts where filling in is allowed
//   username  the account, or ""
//   password  its password, or ""
//   submit    whether a step may be submitted now
//
// It answers {state, detail}:
//
//   "foreign"    not one of the hosts, or not https: nothing was touched
//   "error"      the page shows an error: never fill in or submit again,
//                so that a wrong password is only ever sent once
//   "submitted"  a step was submitted
//   "approve"    the page waits for the user to approve the sign-in on
//                their phone; detail is the number to type there, if any
//   "idle"       nothing to do here
//
// For "submitted" and "idle", detail says what was found and done, for the
// log: which fields (never their values), which button, the page's path.
//
// The rules: fill in only fields a person could see and type into, and only
// when empty; submit a step when something was filled in, when a filled-in
// password or the account is waiting, or on the "stay signed in?" page; tick
// the "don't ask again" boxes; and never switch to another way of signing in,
// so that a push approval stays the way the user signs in.

const location = window.location;
if (location.protocol !== 'https:' || !args.hosts.includes(location.hostname.toLowerCase()))
    return {state: 'foreign'};

const USERNAME = [
    'input[type=email]', 'input[name=loginfmt]', 'input[name=login]', 'input[name=username]',
    'input[name=user]', 'input[id=username]', 'input[id=Username]', 'input[id=userInput]',
    'input[autocomplete=username]',
];
const PASSWORD = ['input[name=passwd]', 'input[type=password]'];
const SUBMIT = [
    'input[data-report-event=Signin_Submit]', 'input[id=idSIButton9]', 'input[type=submit]',
    'button[type=submit]',
];
// "stay signed in" and the two "don't ask again for N days" of the MFA pages
const KEEP = [
    'input[id=KmsiCheckboxField]', 'input[id=idChkBx_SAOTCC_TD]', 'input[id=idChkBx_SAOTCAS_TD]',
    'input[name=DontShowAgain]',
];
const ERRORS = ['[id=passwordError]', '[id=usernameError]', 'div[role=alert]'];
const NUMBER = ['[id=idRichContext_DisplaySign]'];
const STAY_SIGNED_IN = /stay signed in\?|continuar conectado\?|manter.{0,10}conectado\?/i;
const APPROVE = new RegExp([
    'approve (the |your )?sign.?in request', 'enter the number', 'number matching',
    'check your .{0,40}app', 'aprovar (a )?solicitação de entrada', 'insira o número',
    'digite o número', 'verifique (o |seu )?aplicativo',
].join('|'), 'i');

const visible = (el) => {
    if (!el || el.disabled)
        return false;
    const style = window.getComputedStyle(el);
    if (style.visibility === 'hidden' || style.display === 'none')
        return false;
    return el.getClientRects().length > 0;
};

// A field a person can see and type into. Login pages keep fields out of
// sight for password managers: Entra has a password on its account page, off
// screen, and takes a value there for one the browser filled in, which
// changes how it signs in. Filling only what a person would keeps the steps
// theirs.
const typeable = (el) => {
    if (!visible(el) || el.readOnly || el.closest('[aria-hidden=true]'))
        return false;
    const box = el.getBoundingClientRect();
    return box.width > 1 && box.height > 1 && box.right > 0 && box.bottom > 0
        && window.getComputedStyle(el).opacity !== '0';
};

// the element, and the selector that found it
const lookUp = (selectors, shown = visible) => {
    for (const selector of selectors) {
        for (const el of document.querySelectorAll(selector)) {
            if (shown(el))
                return [el, selector];
        }
    }
    return [null, ''];
};
const find = (selectors) => lookUp(selectors)[0];

// as typing does: frameworks listen for these events, not for the value
const fill = (el, value) => {
    el.focus();
    Object.getOwnPropertyDescriptor(HTMLInputElement.prototype, 'value').set.call(el, value);
    el.dispatchEvent(new Event('input', {bubbles: true}));
    el.dispatchEvent(new Event('change', {bubbles: true}));
};

const text = document.body ? document.body.innerText : '';
const error = find(ERRORS);
if (error && error.innerText.trim())
    return {state: 'error', detail: error.innerText.trim().slice(0, 300)};
// Entra's page for a sign-in it turned down, with no field marked
const turnedDown = text.match(/AADSTS\d+:[^\n]*/);
if (turnedDown)
    return {state: 'error', detail: turnedDown[0].trim().slice(0, 300)};

const done = [];
let filled = false;
const [user, userSelector] = lookUp(USERNAME, typeable);
if (user && !user.value && args.username) {
    fill(user, args.username);
    filled = true;
    done.push('account ' + userSelector);
}
// the password may be on the same page as the account, already rendered
const [password, passwordSelector] = lookUp(PASSWORD, typeable);
if (password && !password.value && args.password) {
    fill(password, args.password);
    filled = true;
    done.push('password ' + passwordSelector);
}

for (const selector of KEEP) {
    const box = find([selector]);
    if (box && box.type === 'checkbox' && !box.checked) {
        box.click();
        done.push('ticked ' + selector);
    }
}

const staySignedIn = find(['input[id=KmsiCheckboxField]']) !== null || STAY_SIGNED_IN.test(text);
const passwordWaiting = password !== null && password.value !== '';
// The account is in, but the page did not move on: Entra drops a click that
// comes while it still sets the page up. Only the account, as it was filled
// in: never what the user may be typing there.
const accountWaiting = user !== null && password === null && args.username !== ''
    && user.value.trim().toLowerCase() === args.username.trim().toLowerCase();
const [button, buttonSelector] = lookUp(SUBMIT);
const where = 'at ' + location.pathname;
if (args.submit && (filled || passwordWaiting || accountWaiting || staySignedIn) && button) {
    if (staySignedIn)
        done.push('stay signed in');
    else if (!filled)
        done.push(passwordWaiting ? 'password waiting' : 'account waiting');
    button.click();
    done.push('via ' + buttonSelector, where);
    return {state: 'submitted', detail: done.join(', ')};
}

const number = find(NUMBER);
if (number || APPROVE.test(text))
    return {state: 'approve', detail: number ? number.innerText.trim().slice(0, 10) : ''};
// what the page offers, as it stands
const seen = [];
if (user)
    seen.push('account ' + userSelector + (user.value ? ' (filled)' : ''));
if (password)
    seen.push('password ' + passwordSelector + (password.value ? ' (filled)' : ''));
if (button)
    seen.push('button ' + buttonSelector);
return {state: 'idle', detail: done.concat(seen, [where]).join(', ')};
