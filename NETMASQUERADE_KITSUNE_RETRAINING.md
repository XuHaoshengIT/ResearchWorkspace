# NetMasquerade：四个 Kitsune 数据集从头训练

本文档用于自行重新训练以下四个数据集：

- `ssdp_flood`
- `ssl_renegotiation`
- `syn_dos`
- `video_injection`

训练脚本是 `scripts/retrain_netmasquerade_kitsune.sh`。它不会续训，也不会把旧 agent
载入新训练。每个数据集开始前，脚本会把原来的
`results/netMasquerade/<dataset>/` 整体移动到
`results/netMasquerade/_retrain_backups/<timestamp_pid>/<dataset>/`，然后创建空输出目录并运行
1000 个 episode 的完整训练和两种评估。这样既保证从头训练，也保留旧结果供追查。

## 已核对的对应关系

| 数据集 | 训练/测试流目录 | 本次使用的 NetBeacon 模型 |
| --- | --- | --- |
| `ssdp_flood` | `datasets/kitsune/ssdp_flood/processed/splits/` | `results/netBeacon/ssdp_flood/model.pkl` |
| `ssl_renegotiation` | `datasets/kitsune/ssl_renegotiation/processed/splits/` | `results/netBeacon/ssl_renegotiation/model.pkl` |
| `syn_dos` | `datasets/kitsune/syn_dos/processed/splits/` | `results/netBeacon/syn_dos/model.pkl` |
| `video_injection` | `datasets/kitsune/video_injection/processed/splits/` | `results/netBeacon/video_injection/model.pkl` |

脚本在修改结果目录前会检查：四份 YAML 中的训练集、测试集、NetBeacon 模型、agent
输出和报告输出是否仍符合上表映射，以及所有输入、Traffic-BERT 权重和两个词表是否存在。
任何一项不符合都会直接退出。

## 1. 激活环境

```bash
cd /home/xhs/Documents/ResearchWorkspace
conda activate netmasquerade
```

默认使用当前环境中的 `python`。如果需要指定解释器，可在命令前设置，例如：

```bash
PYTHON_BIN=/home/xhs/anaconda3/envs/netmasquerade/bin/python \
  bash scripts/retrain_netmasquerade_kitsune.sh --dry-run
```

## 2. 先做只读预检

```bash
bash scripts/retrain_netmasquerade_kitsune.sh --device cuda:0 --dry-run
```

`--dry-run` 只核验并打印四组输入映射，不移动旧结果、不启动训练。看到
`Dry run complete` 后再执行正式命令。

## 3. 正式重新训练四个数据集

前台运行（会询问是否归档现有结果）：

```bash
bash scripts/retrain_netmasquerade_kitsune.sh --device cuda:0
```

长时间运行建议使用 `nohup`；非交互模式必须加 `--yes`：

```bash
nohup bash scripts/retrain_netmasquerade_kitsune.sh --device cuda:0 --yes \
  > results/netMasquerade/retrain_all.out 2>&1 &
```

记录后台进程号：

```bash
echo $!
```

观察总日志：

```bash
tail -f results/netMasquerade/retrain_all.out
```

脚本按文档开头的顺序串行训练，避免四个任务同时争用同一块 GPU。切换 GPU 时将
`cuda:0` 改为例如 `cuda:1`。CPU 也能运行，但会明显更慢：`--device cpu`。

## 4. 只重新训练部分数据集

`--dataset` 可以重复使用。只训练一个：

```bash
bash scripts/retrain_netmasquerade_kitsune.sh \
  --dataset syn_dos --device cuda:0
```

训练两个：

```bash
bash scripts/retrain_netmasquerade_kitsune.sh \
  --dataset ssdp_flood --dataset video_injection --device cuda:0
```

若上一次被中断，直接对相应数据集再次运行即可。脚本会把被中断产生的目录再归档，
仍然从空目录和新建 SAC agent 开始，而不是断点续训。

## 5. 输出与完成判定

每个数据集成功后应有：

```text
results/netMasquerade/<dataset>/
├── agent/
│   ├── actor.pth
│   ├── critic_1.pth
│   └── critic_2.pth
├── reproduction.json
└── train.log
```

脚本会检查这五个文件；缺少任何一个都会停止后续数据集。`reproduction.json` 包含训练
统计、有反馈评估和无反馈评估。单数据集日志可用下面的命令查看：

```bash
tail -f results/netMasquerade/ssdp_flood/train.log
```

列出旧结果备份：

```bash
find results/netMasquerade/_retrain_backups -maxdepth 2 -type d
```

备份不会由脚本自动删除。确认新结果可用后，可再自行决定是否清理。

## 6. 常见问题

- 报 `required file is missing`：按错误中的绝对路径补齐数据划分、NetBeacon 模型、词表或
  Traffic-BERT 权重，再重新运行预检。
- 报 `does not map ...`：对应数据集 YAML 被改过。检查
  `baselines/netMasquerade/advGenerate/config/<dataset>.yaml`，不要绕过检查，否则可能把一个
  数据集交给另一个数据集的 NetBeacon 模型。
- CUDA 内存不足：确认没有其他训练占用该 GPU，或换用另一块 GPU。四组任务已经是串行，
  不需要手工并发。
- 中断后重跑：使用同一正式命令即可；当前半成品会进入一个新的时间戳备份目录，并重新训练。
