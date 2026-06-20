// Aurora — UNA sola capa detrás de todo. Las manchas y la velocidad salen de los
// tokens del modo (cian/lento en Pasivo, violeta/más vivo en Hunter). El movimiento
// se desactiva con prefers-reduced-motion (ver theme.css).
export function Aurora() {
  return (
    <div className="ac-aurora" aria-hidden="true">
      <i />
    </div>
  );
}
