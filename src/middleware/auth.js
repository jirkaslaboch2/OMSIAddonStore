function requireAuth(req, res, next) {
  if (!req.user) {
    req.session.returnTo = req.originalUrl;
    req.session.flash = {
      type: 'warning',
      message: 'Please log in to continue.'
    };
    return res.redirect('/login');
  }

  return next();
}

function requireAdmin(req, res, next) {
  if (!req.user) {
    req.session.returnTo = req.originalUrl;
    req.session.flash = {
      type: 'warning',
      message: 'Please log in to continue.'
    };
    return res.redirect('/login');
  }

  if (!req.user.is_admin) {
    req.session.flash = {
      type: 'danger',
      message: 'Administrator access is required.'
    };
    return res.redirect('/dashboard');
  }

  return next();
}

module.exports = {
  requireAuth,
  requireAdmin
};