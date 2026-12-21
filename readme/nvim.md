# Neovim Editor

Parent: [README.md](../README.md)

This page documents the Neovim configuration, plugin commands, LSP servers, Treesitter parsers, and keybindings. All plugins are pinned for Neovim 0.10+ (Debian 13 default).

- **Configuration:** `~/.config/nvim/init.lua`
- **Plugin manager:** [lazy.nvim](https://github.com/folke/lazy.nvim) (bootstraps automatically on first launch)
- **Leader key:** `Space`

## Setup and Maintenance Commands

The dotfiles installer runs plugin and parser synchronization headlessly. To run the same bootstrap on a fresh system:

```bash
nvim --headless '+Lazy! sync' '+TSUpdateSync' +qa
```

| Command | Action |
|---|---|
| `:Lazy` | Open the plugin manager interface |
| `:Mason` | Install or update LSP servers, formatters, and linters |
| `:checkhealth` | Diagnose runtime and plugin issues |
| `:TSUpdate` / `:TSInstallInfo` | Update or list Treesitter parsers |

## Core, Buffer, and Motion Keymaps

| Keys | Action |
|---|---|
| `<leader>w` / `<leader>q` / `<leader>Q` | Save / quit / quit all without saving |
| `<leader>nc` | Open `~/.config/nvim/init.lua` |
| `Esc` | Clear search highlight |
| `s` / `S` | Jump to visible characters / Treesitter nodes (`flash.nvim`) |
| `<S-l>` / `<S-h>` / `<leader>bd` | Next buffer / previous buffer / delete buffer |
| `<C-h/j/k/l>` | Move between editor splits and `tmux` panes |
| `Alt+j` / `Alt+k` | Move selected lines down / up in visual mode |
| `gcc` / `gc{motion}` | Toggle line or motion comments (`Comment.nvim`) |
| `cs"'` | Change surrounding double quotes to single quotes (`nvim-surround`) |

## Telescope and File Tree

| Keys | Action |
|---|---|
| `<leader>ff` / `<leader>fg` | Find files / live grep across project |
| `<leader>fb` / `<leader>fr` | List open buffers / recently opened files |
| `<leader>fh` / `<leader>fs` | Search help tags / LSP document symbols |
| `<leader>/` | Fuzzy-search inside the current buffer |
| `<leader>e` / `<leader>ef` | Toggle file tree / locate current file in tree |

Inside `nvim-tree`: press `Enter` to open, `o` to open while staying in the tree, `O` to expand recursively, `a` to create, `r` to rename, `d` to delete, `x`/`p` to cut/paste, and `g?` to list all bindings.

## LSP and Autocomplete

Mason installs these servers on first launch: `pyright` (Python), `clangd` (C/C++), `rust-analyzer` (Rust), `lua-language-server` (Lua), `intelephense` (PHP), `html-lsp` (HTML), `json-lsp` (JSON), and `yaml-language-server` (YAML). To add another server, run `:Mason`, highlight it, and press `i`.

| Keys | Context | Action |
|---|---|---|
| `gd` / `gD` / `gI` / `gr` | LSP | Go to definition / declaration / implementation / references |
| `K` / `<leader>rn` / `<leader>ca` | LSP | Hover docs / rename symbol / code action |
| `<leader>ld` / `[d` / `]d` | LSP | Show line diagnostics / previous or next diagnostic |
| `Tab` / `Shift+Tab` | Insert popup | Next item or expand snippet / previous item (`friendly-snippets`) |
| `Ctrl-n` / `Ctrl-p` | Insert popup | Next / previous completion item |
| `Enter` / `Ctrl-Space` | Insert popup | Confirm selection / trigger completion manually |
| `Ctrl-d` / `Ctrl-f` / `Ctrl-e` | Insert popup | Scroll docs down or up / cancel completion |

## Treesitter and Git

Preinstalled parsers: `bash`, `c`, `cpp`, `html`, `javascript`, `json`, `lua`, `markdown`, `markdown_inline`, `php`, `python`, `rust`, `toml`, `vim`, `vimdoc`, and `yaml`. Run `:TSInstall <lang>` to add a parser.

> **Note:** The `typescript` parser is omitted because its upstream grammar has a compilation error (`anon_syi_STAR`).

| Keys | Feature | Action |
|---|---|---|
| `Ctrl-Space` / `Ctrl-s` / `Alt-Space` | Treesitter | Start or expand selection / expand to scope / shrink selection |
| `]g` / `[g` | `gitsigns` | Next / previous Git hunk |
| `<leader>gb` / `<leader>gd` | `gitsigns` | Blame current line / diff current file |

## Installed Plugins

- **Theme and UI:** `cyberdream`, `lualine.nvim`, `bufferline.nvim`, `indent-blankline.nvim`, `which-key.nvim`, `todo-comments.nvim`
- **Navigation and editing:** `telescope.nvim`, `telescope-fzf-native`, `nvim-tree.lua`, `flash.nvim`, `nvim-autopairs`, `Comment.nvim`, `nvim-surround`
- **Code intelligence and Git:** `nvim-treesitter`, `nvim-lspconfig`, `mason.nvim`, `mason-lspconfig`, `fidget.nvim`, `nvim-cmp`, `LuaSnip`, `friendly-snippets`, `gitsigns.nvim`

## Customization

Edit `~/.config/nvim/init.lua`, save, and run `:Lazy sync` for plugin changes or `:source %` (or restart Neovim) for options and keymaps.

```lua
vim.cmd("colorscheme tokyonight")
vim.keymap.set("n", "<leader>z", "<cmd>ZenMode<cr>", { desc = "Zen mode" })

opt.tabstop    = 2
opt.shiftwidth = 2
opt.expandtab  = true
```

## Further Reading

- [config/nvim/init.lua](../config/nvim/init.lua)
- [lazy.nvim Documentation](https://github.com/folke/lazy.nvim)
- `:Telescope help_tags`
- [LearnVim Cheatsheet](https://learnvim.irian.to/)
