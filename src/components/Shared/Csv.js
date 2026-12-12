// © 2023 Amazon Web Services, Inc. or its affiliates. All Rights Reserved.
// This AWS Content is provided subject to the terms of the AWS Customer Agreement available at
// http: // aws.amazon.com/agreement or other written agreement between Customer and either
// Amazon Web Services, Inc. or Amazon Web Services EMEA SARL or both.

// Spreadsheet applications run a cell that starts with one of these characters
// as a formula. Justifications, comments and ticket numbers are free text typed
// by requesters, so exported cells are prefixed with a quote to keep them text.
// Leading whitespace is ignored by spreadsheets, so it is ignored here too.
const FORMULA_START = /^\s*[=+\-@]/;

export function csvSafeValue(value) {
  if (typeof value === "string" && FORMULA_START.test(value)) {
    return `'${value}`;
  }
  if (Array.isArray(value)) {
    return value.map(csvSafeValue);
  }
  return value;
}

export function csvSafe(items) {
  return (items || []).map((item) =>
    Object.fromEntries(
      Object.entries(item || {}).map(([key, value]) => [key, csvSafeValue(value)])
    )
  );
}
