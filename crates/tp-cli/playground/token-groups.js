const encoder = new TextEncoder();
const graphemes = new Intl.Segmenter(undefined, { granularity: "grapheme" });

function lowerBound(boundaries, offset) {
  let low = 0;
  let high = boundaries.length - 1;
  while (low < high) {
    const index = Math.floor((low + high) / 2);
    if (boundaries[index] < offset) low = index + 1;
    else high = index;
  }
  return low;
}

export function groupTokenSpans(text, tokens) {
  const boundaries = [0];
  for (const { segment } of graphemes.segment(text)) {
    boundaries.push(boundaries.at(-1) + encoder.encode(segment).length);
  }
  const length = boundaries.at(-1);

  const spans = tokens.flatMap(({ start, end }, index) => {
    if (start < 0 || end <= start || end > length) return [];
    const first = lowerBound(boundaries, start);
    return [{
      start: boundaries[first] === start ? start : boundaries[first - 1],
      end: boundaries[lowerBound(boundaries, end)],
      index,
    }];
  });
  spans.sort((first, second) => first.start - second.start || first.index - second.index);

  const groups = [];
  for (const span of spans) {
    const previous = groups.at(-1);
    if (previous && span.start < previous.end) {
      previous.end = Math.max(previous.end, span.end);
      previous.indices.push(span.index);
    } else {
      groups.push({ start: span.start, end: span.end, indices: [span.index] });
    }
  }
  return groups;
}
