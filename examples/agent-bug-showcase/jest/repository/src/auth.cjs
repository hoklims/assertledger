function isAllowedRole(role, allowedRoles) {
  return Array.isArray(allowedRoles) && allowedRoles.includes(role);
}

module.exports = { isAllowedRole };
