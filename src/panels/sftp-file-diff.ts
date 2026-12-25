export type Difference = { kind: 'removed' | 'added' | 'unchanged'; value: string };

function toLines(text: string): string[] {
  return text.replace(/\r\n?/g, '\n').match(/[^\n]*\n|[^\n]+$/g) ?? [];
}

export function compareLines(source: string, target: string): Difference[] {
  const left = toLines(source);
  const right = toLines(target);
  if (left.length > 1500 || right.length > 1500) {
    throw new Error('Comparison supports up to 1,500 lines per file.');
  }

  const rowWidth = right.length + 1;
  const lengths = new Uint16Array((left.length + 1) * rowWidth);
  for (let i = left.length - 1; i >= 0; i -= 1) {
    for (let j = right.length - 1; j >= 0; j -= 1) {
      const index = i * rowWidth + j;
      lengths[index] = left[i] === right[j]
        ? 1 + lengths[index + rowWidth + 1]
        : Math.max(lengths[index + rowWidth], lengths[index + 1]);
    }
  }

  const differences: Difference[] = [];
  let i = 0;
  let j = 0;
  while (i < left.length || j < right.length) {
    if (i < left.length && j < right.length && left[i] === right[j]) {
      differences.push({ kind: 'unchanged', value: left[i] });
      i += 1;
      j += 1;
    } else if (j === right.length || (i < left.length && lengths[(i + 1) * rowWidth + j] >= lengths[i * rowWidth + j + 1])) {
      differences.push({ kind: 'removed', value: left[i] });
      i += 1;
    } else {
      differences.push({ kind: 'added', value: right[j] });
      j += 1;
    }
  }
  return differences;
}
