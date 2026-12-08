export function pluralRu(
  value: number,
  one: string,
  few: string,
  many: string,
) {
  const mod100 = value % 100,
    mod10 = value % 10;
  return mod100 >= 11 && mod100 <= 14
    ? many
    : mod10 === 1
      ? one
      : mod10 >= 2 && mod10 <= 4
        ? few
        : many;
}
