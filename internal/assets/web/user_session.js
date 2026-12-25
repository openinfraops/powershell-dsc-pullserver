// web/user_session.js
// Handles user menu display, role retrieval, logout, and menu activation based on the URL

function clearLegacyBrowserAuthState() {
    localStorage.removeItem('jwt_token');
    localStorage.removeItem('jwt_exp');
    document.cookie = 'jwt_token=; path=/; expires=Thu, 01 Jan 1970 00:00:00 GMT';
    document.cookie = 'token=; path=/; expires=Thu, 01 Jan 1970 00:00:00 GMT';
}

// Displays the username and admin menu based on the /api/v1/my API (JWT via cookie)
document.addEventListener('DOMContentLoaded', function() {
    window.apiFetch('/api/v1/my', { credentials: 'same-origin' })
        .then(function(resp) {
            if (!resp.ok) throw new Error('not auth');
            return resp.json();
        })
        .then(function(user) {
            // Stores the user globally
            window.currentUser = user;
            // Records the console-session expiry so jwt_session.js can warn and
            // renew before it happens.
            if (window.setSessionTimes) {
                window.setSessionTimes(user.session_expires_at, user.session_max_expires_at, user.session_idle_minutes);
            }
            // Displays the email in the menu
            if (user && user.email) {
                document.getElementById('userName').textContent = user.email;
            }
            // Shows or hides the admin menu based on the role
            var adminMenu = document.getElementById('adminMenu');
            if (adminMenu) {
                if (user && user.role === 'admin') {
                    adminMenu.style.display = '';
                } else {
                    adminMenu.style.display = 'none';
                }
            }
            // Signals that the user is ready
            window.dispatchEvent(new Event('userReady'));
        })
        .catch(function() {
            // A mid-session 401 is handled by the session-expired modal (item 7);
            // only redirect to login on a genuinely missing session (no cookie).
            if (!window.__sessionExpiredModal) {
                window.location.href = '/web/login';
            }
        });
});
// Logout
document.addEventListener('DOMContentLoaded', function() {
    const btn = document.getElementById('logoutBtn');
    if (btn) {
        btn.onclick = function() {
            // Calls the backend to delete the JWT cookie (HttpOnly)
            fetch('/api/v1/logout', { method: 'POST', credentials: 'same-origin' })
                .finally(function() {
                    clearLegacyBrowserAuthState();
                    window.location.href = '/web/login';
                });
        };
    }
});

document.addEventListener('DOMContentLoaded', function() {
    const aboutMenuItem = document.getElementById('aboutMenuItem');
    if (!aboutMenuItem) {
        return;
    }

    aboutMenuItem.addEventListener('click', function(event) {
        event.preventDefault();

        fetch('/api/v1/about', { credentials: 'same-origin' })
            .then(function(resp) {
                if (!resp.ok) {
                    throw new Error('about fetch failed');
                }
                return resp.json();
            })
            .then(function(info) {
                document.getElementById('aboutBuildVersion').textContent = info.build_version || '-';
                document.getElementById('aboutDbVersion').textContent = info.db_version || '-';
                var releaseBlock = document.getElementById('aboutReleaseBlock');
                var latest = document.getElementById('aboutLatestRelease');
                if (!info.release_check_enabled) {
                    // The scheduled release_check task is disabled, so no
                    // "Latest release" value is maintained: hide the block
                    // rather than showing a stale or unavailable value.
                    releaseBlock.style.display = 'none';
                } else {
                    releaseBlock.style.display = '';
                    if (info.release_check_ok && info.latest_release) {
                        // Build the release link with the DOM API so the
                        // upstream tag and URL are rendered as text/data,
                        // never parsed as HTML (they come from the configured
                        // release repository and are therefore untrusted).
                        latest.textContent = '';
                        if (info.latest_release_url) {
                            var a = document.createElement('a');
                            a.href = info.latest_release_url;
                            a.target = '_blank';
                            a.rel = 'noopener noreferrer';
                            a.textContent = info.latest_release;
                            latest.appendChild(a);
                        } else {
                            latest.textContent = info.latest_release;
                        }
                        var badge = document.createElement('span');
                        var badgeText = info.update_available ? 'Update available' : 'OK';
                        badge.className = info.update_available
                            ? 'badge badge-warning ml-1'
                            : 'badge badge-success ml-1';
                        badge.textContent = badgeText;
                        latest.appendChild(badge);
                    } else {
                        latest.textContent = 'Unavailable';
                    }
                }
                $('#aboutModal').modal('show');
            })
            .catch(function() {
                document.getElementById('aboutBuildVersion').textContent = 'Unavailable';
                document.getElementById('aboutDbVersion').textContent = 'Unavailable';
                var releaseBlock = document.getElementById('aboutReleaseBlock');
                if (releaseBlock) {
                    releaseBlock.style.display = '';
                }
                document.getElementById('aboutLatestRelease').textContent = 'Unavailable';
                $('#aboutModal').modal('show');
            });
    });
});
// The active menu item and the open Admin tree are now rendered server-side
// (the layout handlers pass an "ActiveMenu" key to the template, which menu.tmpl
// turns into the "active" / "menu-open" classes). We therefore no longer
// re-derive the active state client-side: doing so after DOMContentLoaded left
// the hard-coded Dashboard item highlighted for a moment on page navigation
// (a flash) before the script corrected it. The server renders the correct item
// before the first paint, so there is nothing to fix here.
