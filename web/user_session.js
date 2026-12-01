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
    fetch('/api/v1/my', { credentials: 'same-origin' })
        .then(function(resp) {
            if (!resp.ok) throw new Error('not auth');
            return resp.json();
        })
        .then(function(user) {
            // Stores the user globally
            window.currentUser = user;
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
            // If not authenticated, redirect to login
            window.location.href = '/web/login';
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
                var latest = document.getElementById('aboutLatestRelease');
                if (info.release_check_ok && info.latest_release) {
                    if (info.latest_release_url) {
                        latest.innerHTML = '<a href="' + info.latest_release_url + '" target="_blank" rel="noopener noreferrer">' + info.latest_release + '</a>';
                    } else {
                        latest.textContent = info.latest_release;
                    }
                    if (info.update_available) {
                        latest.innerHTML += ' <span class="badge badge-warning ml-1">Update available</span>';
                    } else {
                        latest.innerHTML += ' <span class="badge badge-success ml-1">OK</span>';
                    }
                } else {
                    latest.textContent = 'Unavailable';
                }
                $('#aboutModal').modal('show');
            })
            .catch(function() {
                document.getElementById('aboutBuildVersion').textContent = 'Unavailable';
                document.getElementById('aboutDbVersion').textContent = 'Unavailable';
                document.getElementById('aboutLatestRelease').textContent = 'Unavailable';
                $('#aboutModal').modal('show');
            });
    });
});
// Dynamically activates the menu based on the URL
document.addEventListener('DOMContentLoaded', function() {
    var normalizePath = function(value) {
        if (!value) {
            return '/';
        }
        if (value.length > 1 && value.endsWith('/')) {
            return value.slice(0, -1);
        }
        return value;
    };

    var path = normalizePath(window.location.pathname);

    document.querySelectorAll('.main-sidebar .nav-item.has-treeview').forEach(function(item) {
        item.classList.remove('menu-open');
    });

    document.querySelectorAll('.main-sidebar .nav-link').forEach(function(link) {
        link.classList.remove('active');
    });

    var links = document.querySelectorAll('.main-sidebar .nav-link[href]');
    links.forEach(function(link) {
        var href = link.getAttribute('href');
        if (!href || href === '#') {
            return;
        }

        var linkPath = normalizePath(href.split('?')[0].split('#')[0]);
        if (linkPath !== path) {
            return;
        }

        link.classList.add('active');

        var parentTree = link.closest('.nav-item.has-treeview');
        if (parentTree) {
            parentTree.classList.add('menu-open');
        }
    });
});
