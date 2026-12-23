function(deadline) {
  if (this.mode !== 'read' || !this.check() || performance.now() >= deadline) return null;
  const value = this.value();
  this.dispose();
  return value;
}