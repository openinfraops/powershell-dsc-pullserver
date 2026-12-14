// Retrieves the JWT token and its expiration from the URL.
function getParam(name) {
    const url = new URL(window.location.href);
    return url.searchParams.get(name);
}
const token = getParam('jwt_token');
const exp = getParam('exp');
if (token) {
    localStorage.setItem('jwt_token', token);
    if (exp) localStorage.setItem('jwt_exp', exp);
}
// Redirects to the web home page.
window.location.replace('/web');
