# Using the Help page

The **Help** page in the sidebar shows these documents inside CMDdy. It is a small Markdown viewer built into
the app: nothing is fetched from the internet.

![The Help page](screenshots/help.png)

## Moving around

- **Contents** returns to the [help index](index.md).
- **Back** goes to the previous page.
- Links between documents open inside the viewer. Links to other websites open in a new tab.
- **Search** looks through every document linked from the index, and the README, and jumps to the matching
  heading.

## Linking to a page

Every document and every heading has its own address, so you can bookmark or share it:

| Address | Opens |
| --- | --- |
| `#/help` | The help index |
| `#/help/docs/layer4.md` | A document |
| `#/help/docs/layer4.md#match-protocols` | A heading in a document |
| `#/help/README.md` | The README |

Add the address after CMDdy's URL, for example `https://cmddy.lan:8443/#/help/docs/security.md`.

## Writing documents that link to each other

The documents are plain Markdown in the `docs` folder of the source code, with relative links, so they work the
same in CMDdy, on GitHub and in any editor:

```markdown
See [Layer 4 hosts](layer4.md#match-protocols) and the [README](../README.md#installation).
![Sites & Routes](screenshots/sites.png)
```

Heading anchors are the heading text in lower case, with spaces turned into dashes and punctuation removed.

The viewer supports headings, paragraphs, **bold**, *italic*, `code`, code blocks, lists, tables, block quotes
(a quote starting with **Note:** or **Warning:** is highlighted), links and images. Raw HTML is shown as text,
never run.

## Where the files come from

The documents are built into the CMDdy executable when it is compiled, so the help always matches the version
you are running. The viewer can only open `README.md`, `README-linux.md`, `CHANGELOG.md` and the files in
`docs`.
