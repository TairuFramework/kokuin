# @kokuin/test-utils

Private test helpers shared by kokuin packages. This package is not published.

- `checkGolden(path, cases)`: compares `cases` with the golden vector file at `path`, or rewrites the file when `UPDATE_GOLDEN=1`.
