# ResearchWorkspace

| 目录 | 职责与现有内容 |
| --- | --- |
| `datasets/` | 数据集按名称共享。fuzzing 含四份原始划分，trafficBertVocab 含时间和包长词表，mawi 预留良性预训练语料。flows.py 提供流记录读取和特征提取。 |
| `targetDetectors/` | 独立下游检测器。netBeacon 包含分类器、训练代码、配置和固定模型包。flowLens、kitsune 和 xgBoost 预留。 |
| `baselines/` | 按方法存放对照代码。netMasquerade 包含 packetProcessing、trafficMimic 和发布的良性预训练权重。randomMutation 预留。 |
| `proposedMethod/` | 自有方法开发目录。可复用工作区的流数据接口与独立检测器。 |
| `evaluation/` | 离线检测评估入口和评估结果。 |
| `results/` | 各次训练产生的配置、指标和模型。 |

## 在工作区根目录运行

```bash
conda activate netmasquerade
python -m targetDetectors.netBeacon.train
python -m evaluation.evaluate_netbeacon
```

NetBeacon 采用发布版分类器和训练参数。默认按种子 512 从 fuzzing 训练池中每类取 100 条，测试覆盖 270 条良性和 270 条恶意流。每次训练在 results/netBeacon 下新建目录。评估默认读取 targetDetectors/netBeacon/models/fuzzing 下的固定模型，输出 JSON；用 --bundle 可以选择另一次训练的产物目录。已有独立评估结果见 [Fuzzing.json](evaluation/netBeacon/Fuzzing.json)。

## NetMasquerade 的数据处理和良性流量建模

packetProcessing 负责将捕获文件转为包级 CSV 和流记录。trafficMimic 实现 Traffic-BERT。词表和预训练数据输入均在 [bert.yaml](baselines/netMasquerade/trafficMimic/config/bert.yaml) 中引用 datasets 下的路径。发布权重属于该方法，存放在 baselines/netMasquerade/pretrainedModels。处理新采集时，将原始文件、中间 CSV 和处理后的流写入 datasets 下相应数据集目录。原始 pcap 解析需要 tshark。

```bash
python -m baselines.netMasquerade.packetProcessing.FilterPackets --help
python -m baselines.netMasquerade.packetProcessing.GenerateFlows --help
python -m baselines.netMasquerade.trafficMimic.train --help
```

本机验证了两个预处理入口、两个发布词表、配套权重的严格加载以及一条 Fuzzing 良性测试流的前向计算。两个输出张量形状分别为 [1, 512, 56] 和 [1, 512, 1606]，数值均有限。MAWI 训练和测试 pickle 尚缺，未进行预训练或 pcap 转换。

自动规避训练代码位于 `baselines/netMasquerade/advGenerate`，复用共享 fuzzing 数据、固定 NetBeacon 模型包和发布版 Traffic-BERT 权重。脚本可以从任意当前目录调用；默认使用 `cuda:0`：

```bash
# 先训练当前 scikit-learn 环境兼容的 NetBeacon
bash scripts/train_target_model.sh

# 完整 SAC 训练及有反馈/无反馈评估
bash scripts/run_netmasquerade.sh --device cuda:0

# 数据集快速检查
python -m baselines.netMasquerade.inspect_dataset
```

目标模型写入 `results/netBeacon/target/`，攻击的 agent 与复现实验报告写入 `results/netMasquerade/`。仓库附带的固定 NetBeacon pickle 由 scikit-learn 1.2.2 生成；若当前版本不同，应先运行上述训练脚本。完整攻击训练默认 1000 个 episode，CPU 可运行但耗时会很长。

## 来源与适配

以本机 NetMasquerade 源目录为迁移来源。保留上游许可证、NetBeacon 分类器和 Traffic-BERT 网络结构。迁移调整了模块导入、配置路径、旧流记录读取、检测器训练结果目录和离线评估入口。固定模型包中的 SHA256SUMS 用于核对模型与配置；数据文件、词表和预训练权重各有校验清单。
