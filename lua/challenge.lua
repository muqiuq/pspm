-- POST /.pspm/challenge/verify on the site's host names (docs/browser-challenge.md §4.3):
-- check a solution of the browser challenge and set the pass.
return require("pow").verify()
