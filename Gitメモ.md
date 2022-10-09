# Gitメモ

[GitHubでFork/cloneしたリポジトリを本家リポジトリに追従する](https://qiita.com/xtetsuji/items/555a1ef19ed21ee42873)

```shell
$ git remote add upstream https://github.com/matanki-saito/EU4dll.git
$ git fetch upstream
```

rebaseする

```shell
$ git checkout master
$ git rebase upstream/master
```