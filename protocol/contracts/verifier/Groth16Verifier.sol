
// SPDX-License-Identifier: MIT

pragma solidity ^0.8.25;

/// @title Groth16 verifier template.
/// @notice Supports verifying Groth16 proofs over BLS12-381 using EIP-2537 precompiles.
/// @dev Requires solc >= 0.8.25 (or >= 0.8.24 with --evm-version cancun) for mcopy,
/// and EIP-2537 precompiles (Pectra/Prague) at runtime.
contract Verifier {

    /// Some of the provided public input values are larger than the field modulus.
    /// @dev Public input elements are not automatically reduced, as this is can be
    /// a dangerous source of bugs.
    error PublicInputNotInField();

    /// The proof is invalid.
    /// @dev This can mean that provided Groth16 proof points are not on their
    /// curves, that pairing equation fails, or that the proof is not for the
    /// provided public input.
    error ProofInvalid();
    /// The commitment is invalid
    /// @dev This can mean that provided commitment points and/or proof of knowledge are not on their
    /// curves, that pairing equation fails, or that the commitment and/or proof of knowledge is not for the
    /// commitment key.
    error CommitmentInvalid();

    // Addresses of precompiles
    uint256 constant PRECOMPILE_MODEXP = 0x05;
    uint256 constant PRECOMPILE_BLS12_G1ADD = 0x0b;
    uint256 constant PRECOMPILE_BLS12_G1MSM = 0x0c;
    uint256 constant PRECOMPILE_BLS12_PAIR = 0x0f;

    // BLS12-381 scalar field Fr order R.
    uint256 constant R = 0x73eda753299d7d483339d80809a1d80553bda402fffe5bfeffffffff00000001;

    // Groth16 alpha point in G1
    uint256 constant ALPHA_X_HI = 4968762653577507298790454176530456230;
    uint256 constant ALPHA_X_LO = 22371338800379520172001311316068837370810516942609125018632904089724225435643;
    uint256 constant ALPHA_Y_HI = 23520100860235735784428849787432189908;
    uint256 constant ALPHA_Y_LO = 42866166777466430385526766109834563439592061842024780972760692179782708571900;

    // Groth16 beta point in G2 (negated)
    uint256 constant BETA_NEG_X_0_HI = 25090676608829933529817387637561285277;
    uint256 constant BETA_NEG_X_0_LO = 98455139539529536471422708479649498605776244942876623589172168338425963042425;
    uint256 constant BETA_NEG_X_1_HI = 15517674611865684258699984880152376435;
    uint256 constant BETA_NEG_X_1_LO = 82860921920867149154320392090675595498259782280053932250328601260748853902187;
    uint256 constant BETA_NEG_Y_0_HI = 30525644217825966147850057570609859381;
    uint256 constant BETA_NEG_Y_0_LO = 76378102686658800665603330443984054327412731447832267946726004520802180434750;
    uint256 constant BETA_NEG_Y_1_HI = 6097089777620501744460978979067100682;
    uint256 constant BETA_NEG_Y_1_LO = 16342707395855325973544836064027235656853412235741061066653799792025402183940;

    // Groth16 gamma point in G2 (negated)
    uint256 constant GAMMA_NEG_X_0_HI = 18439936749117212548965627176608607860;
    uint256 constant GAMMA_NEG_X_0_LO = 55479571011796307906953650354238657625165229668574631881143736102300445276162;
    uint256 constant GAMMA_NEG_X_1_HI = 23674537205724733202101939454106099790;
    uint256 constant GAMMA_NEG_X_1_LO = 34342070260546177317822839946438707531997182809178000780718428840576899531679;
    uint256 constant GAMMA_NEG_Y_0_HI = 2728240880617782179471338387660689457;
    uint256 constant GAMMA_NEG_Y_0_LO = 64894284458954613593776979106586857354932880697335680607323741993865649717009;
    uint256 constant GAMMA_NEG_Y_1_HI = 13618967519307123246336227562925296405;
    uint256 constant GAMMA_NEG_Y_1_LO = 65994228983763423289189446946415221743953902805592996656189351056771819440819;

    // Groth16 delta point in G2 (negated)
    uint256 constant DELTA_NEG_X_0_HI = 28029914340402211772381084066412852320;
    uint256 constant DELTA_NEG_X_0_LO = 20604092417610613047930048009623100683933726565893029261476014603986422868623;
    uint256 constant DELTA_NEG_X_1_HI = 7835078348496474636585372175390725695;
    uint256 constant DELTA_NEG_X_1_LO = 33803255545009144251105898537438360516387466083389880587084406922605586378069;
    uint256 constant DELTA_NEG_Y_0_HI = 5427523392579471476494765989116399064;
    uint256 constant DELTA_NEG_Y_0_LO = 111180961437233328378937712994510174245003732488360115505738869130267840899974;
    uint256 constant DELTA_NEG_Y_1_HI = 19589386533663871512433731763340710385;
    uint256 constant DELTA_NEG_Y_1_LO = 102232743913684316359946165781339548178146115603437781709376526920032048537214;
    // Pedersen G point in G2
    uint256 constant PEDERSEN_G_X_0_HI = 21419241028931929195076931831145294957;
    uint256 constant PEDERSEN_G_X_0_LO = 27453176726860849227491458292949681156937119326889681882436177938518254440429;
    uint256 constant PEDERSEN_G_X_1_HI = 8902918668341744900168189091148391535;
    uint256 constant PEDERSEN_G_X_1_LO = 108066730878660144880998660539206823057802824063337603310256511767651813402953;
    uint256 constant PEDERSEN_G_Y_0_HI = 13675562276228430448702506118877094268;
    uint256 constant PEDERSEN_G_Y_0_LO = 39698080096655677975608023013968089822307701846509512557071676767995500215809;
    uint256 constant PEDERSEN_G_Y_1_HI = 19394846251387117843714564555069227957;
    uint256 constant PEDERSEN_G_Y_1_LO = 39170597178398925495182093860076016400756868155807777227022999776452844583295;

    // Pedersen GSigmaNeg point in G2
    uint256 constant PEDERSEN_GSIGMANEG_X_0_HI = 6500048013052053217665070404758261058;
    uint256 constant PEDERSEN_GSIGMANEG_X_0_LO = 71520825127040369687600760083664337357489517012354474129578347899884189427636;
    uint256 constant PEDERSEN_GSIGMANEG_X_1_HI = 22440665311698653747266409970766777807;
    uint256 constant PEDERSEN_GSIGMANEG_X_1_LO = 99806764535094232698866141608529010649122680117315072783601623250973422542301;
    uint256 constant PEDERSEN_GSIGMANEG_Y_0_HI = 23024805127361369841062992498112533937;
    uint256 constant PEDERSEN_GSIGMANEG_Y_0_LO = 80250532051285721228804116025058250867311324195533303061268764208450413320015;
    uint256 constant PEDERSEN_GSIGMANEG_Y_1_HI = 3999384395956382262031006521765380859;
    uint256 constant PEDERSEN_GSIGMANEG_Y_1_LO = 63019012511767164420495424111482248486188456204900946968660012754698213730634;

    // Constant and public input points
    uint256 constant CONSTANT_X_HI = 10401037663802572889115958330938522395;
    uint256 constant CONSTANT_X_LO = 108956466139981861104325113992454763396930212898305949080008739346332770986148;
    uint256 constant CONSTANT_Y_HI = 18953548025449452627862555995030653834;
    uint256 constant CONSTANT_Y_LO = 51458898408199386812234639297076367721346105894721399045648900672377007423430;
    uint256 constant PUB_0_X_HI = 2813167706666151461415544359000241308;
    uint256 constant PUB_0_X_LO = 16666867929565514515468263144948201559683457334185191838842909190702434086837;
    uint256 constant PUB_0_Y_HI = 27726485037360465425699389663197314140;
    uint256 constant PUB_0_Y_LO = 49730209305640488385133673462547826980723018362023601471811006800321533933709;
    uint256 constant PUB_1_X_HI = 5820990003872520812914719042685548763;
    uint256 constant PUB_1_X_LO = 39562714407384309233121031489635332148500587176282130139306077110732842775345;
    uint256 constant PUB_1_Y_HI = 7100469221616636637764092722440300972;
    uint256 constant PUB_1_Y_LO = 28519871495334916424423791184584687340876390150492364942167819598921458227869;
    uint256 constant PUB_2_X_HI = 24014510719245826946710870588286353832;
    uint256 constant PUB_2_X_LO = 25383227822480869513968205165258326208891560704837272248740796992214186130283;
    uint256 constant PUB_2_Y_HI = 27283911090977055451218344354837043575;
    uint256 constant PUB_2_Y_LO = 15489892979880284646708016205381657388877647188560183818454096642510699230488;
    uint256 constant PUB_3_X_HI = 16743892038466062481862282830102833001;
    uint256 constant PUB_3_X_LO = 101392028212033188637788291451353384708390302361133475997900127042760432051224;
    uint256 constant PUB_3_Y_HI = 22537692972437138693396411874490552773;
    uint256 constant PUB_3_Y_LO = 23583138982959104463385152292972907481443210735035994329542138707376503854776;
    uint256 constant PUB_4_X_HI = 29594677855023794741656612304642575684;
    uint256 constant PUB_4_X_LO = 71193223921773200475093922156244777140848010746788376812682447142037522958823;
    uint256 constant PUB_4_Y_HI = 14282602414740794632992187032912927119;
    uint256 constant PUB_4_Y_LO = 56971818633060671368650140020687933927799397021545519414629619159775622796306;
    uint256 constant PUB_5_X_HI = 10746451319760574932763976475952107793;
    uint256 constant PUB_5_X_LO = 11363531344185559871922140815582996312878870641350374848802859562052912566513;
    uint256 constant PUB_5_Y_HI = 14374949487949994064283193783690558838;
    uint256 constant PUB_5_Y_LO = 24260982198219004077053134763530466258158398438114148986810040687524436062989;
    uint256 constant PUB_6_X_HI = 5293471034710441459175284782408944218;
    uint256 constant PUB_6_X_LO = 18428346249315748609393098565223531696871905641592599086264396192421058891269;
    uint256 constant PUB_6_Y_HI = 30109119853253042155378357266272420535;
    uint256 constant PUB_6_Y_LO = 110249423032786615245166422826511094004994985689129232829146367760442120497883;
    uint256 constant PUB_7_X_HI = 26137916947060862198534771933084011726;
    uint256 constant PUB_7_X_LO = 25957557868203165981854651152510294879119555733006019227208929655403351306241;
    uint256 constant PUB_7_Y_HI = 18714058178758038707470126881487182960;
    uint256 constant PUB_7_Y_LO = 80126595517626847202235843499531666576788698886679835116635843565809864112965;
    uint256 constant PUB_8_X_HI = 24598843472937281544974696516439594906;
    uint256 constant PUB_8_X_LO = 98379574839689473155040849082711694039041194761340038215260081144340133694397;
    uint256 constant PUB_8_Y_HI = 21267266512203342646729519302050215250;
    uint256 constant PUB_8_Y_LO = 27236243275922503410463994819177756942287600937734132626485973079906333948707;
    uint256 constant PUB_9_X_HI = 13142399665306124490609686677890129455;
    uint256 constant PUB_9_X_LO = 110191307512492086188795327321155773657141934332701941423229046307039021440038;
    uint256 constant PUB_9_Y_HI = 11132778968384282298829679208596058756;
    uint256 constant PUB_9_Y_LO = 9517348146390609959181185605663767734060870502878478631686412292956764673530;
    uint256 constant PUB_10_X_HI = 7097706430262788365896375173974599521;
    uint256 constant PUB_10_X_LO = 77242507629247547862067216855131410439541299123722405905927552692662379438330;
    uint256 constant PUB_10_Y_HI = 16949433795560286204245226897391361245;
    uint256 constant PUB_10_Y_LO = 114617611592556482897931340605268201360519465456261413752693926671539932563915;
    uint256 constant PUB_11_X_HI = 5225201702539832527901468718617813548;
    uint256 constant PUB_11_X_LO = 95144014208831472485692795179234596674041428678145260225276813430527658177693;
    uint256 constant PUB_11_Y_HI = 26722796762661372396667388104082175594;
    uint256 constant PUB_11_Y_LO = 79834250234253232139737280401090448417748654730849346716813012048507347501962;
    uint256 constant PUB_12_X_HI = 3944354792048240571083753377178313564;
    uint256 constant PUB_12_X_LO = 106681687682749849586176929641837966696185436647957916609813383571166901101466;
    uint256 constant PUB_12_Y_HI = 28237173257225247480045328819165629753;
    uint256 constant PUB_12_Y_LO = 62914426893956213951999823733551362804487516380671350964539462178377396074704;
    uint256 constant PUB_13_X_HI = 15779830931685606136123158518808748373;
    uint256 constant PUB_13_X_LO = 46822947092803184654027127453947827897907883803545492270824465279933720853436;
    uint256 constant PUB_13_Y_HI = 14892931300000147751533827930435229477;
    uint256 constant PUB_13_Y_LO = 110950798228694198096559843310290272314638672420408524222450637740719616892299;
    uint256 constant PUB_14_X_HI = 22025887750591322912942845296777537394;
    uint256 constant PUB_14_X_LO = 22428416873626236659052816670340863401904620748568141984422309555158767272402;
    uint256 constant PUB_14_Y_HI = 10954959041800893105747047501382613180;
    uint256 constant PUB_14_Y_LO = 61319467944299959785649093358324974606774177445343512255810845582860547935921;
    uint256 constant PUB_15_X_HI = 34486498445847999735322720947780837189;
    uint256 constant PUB_15_X_LO = 60164912355365100162466249306495351953970776077121497317464720458677974353290;
    uint256 constant PUB_15_Y_HI = 6839411748144699771986885463522561870;
    uint256 constant PUB_15_Y_LO = 27273860444751073640472179063530322122572810868079728709825205289764861302847;
    uint256 constant PUB_16_X_HI = 28719631424774530923474899753782332283;
    uint256 constant PUB_16_X_LO = 33751555006908063282728368828212648386643075732581102558943986666301904218423;
    uint256 constant PUB_16_Y_HI = 5982498749382654149297493872927972188;
    uint256 constant PUB_16_Y_LO = 68017026487541353889559634589589484116541612624241140501772040583673881428731;
    uint256 constant PUB_17_X_HI = 26303563515936520341458618237113800986;
    uint256 constant PUB_17_X_LO = 105557186089984508574377061564522128970163431650921432409301704207863507322341;
    uint256 constant PUB_17_Y_HI = 20797584988194622107147588283837619623;
    uint256 constant PUB_17_Y_LO = 29233535834309124498698356646195388876727596156061200526669202848431169957582;

    /// Compute the public input linear combination.
    /// @notice Uses BLS12-381 G1 MSM precompile (EIP-2537) for efficient computation.
    /// @notice Computes the multi-scalar-multiplication of the public input
    /// elements and the verification key including the constant term.
    /// @param input The public inputs. These are elements of the scalar field Fr.
    /// @param publicCommitments public inputs generated from pedersen commitments.
    /// @param commitments The Pedersen commitments from the proof (padded to 128 bytes each).
    /// @return x_hi The high part of the X coordinate of the resulting G1 point.
    /// @return x_lo The low part of the X coordinate.
    /// @return y_hi The high part of the Y coordinate.
    /// @return y_lo The low part of the Y coordinate.
    function publicInputMSM(
        uint256[17] calldata input,
        uint256[1] memory publicCommitments,
        uint256[4] memory commitments
    )
    internal view returns (uint256 x_hi, uint256 x_lo, uint256 y_hi, uint256 y_lo) {
        // The addition buffer holds the fixed point followed by the result of the MSM.
        bool success = true;
        assembly ("memory-safe") {
            let f := mload(0x40)
            mstore(f, CONSTANT_X_HI)
            mstore(add(f, 0x20), CONSTANT_X_LO)
            mstore(add(f, 0x40), CONSTANT_Y_HI)
            mstore(add(f, 0x60), CONSTANT_Y_LO)
            let terms := add(f, 0x80)
            let s
            // Element 0: PUB_0
            mstore(add(terms, 0x0), PUB_0_X_HI)
            mstore(add(terms, 0x20), PUB_0_X_LO)
            mstore(add(terms, 0x40), PUB_0_Y_HI)
            mstore(add(terms, 0x60), PUB_0_Y_LO)
            s := calldataload(input)
            mstore(add(terms, 0x80), s)
            success := and(success, lt(s, R))
            // Element 1: PUB_1
            mstore(add(terms, 0xa0), PUB_1_X_HI)
            mstore(add(terms, 0xc0), PUB_1_X_LO)
            mstore(add(terms, 0xe0), PUB_1_Y_HI)
            mstore(add(terms, 0x100), PUB_1_Y_LO)
            s := calldataload(add(input, 0x20))
            mstore(add(terms, 0x120), s)
            success := and(success, lt(s, R))
            // Element 2: PUB_2
            mstore(add(terms, 0x140), PUB_2_X_HI)
            mstore(add(terms, 0x160), PUB_2_X_LO)
            mstore(add(terms, 0x180), PUB_2_Y_HI)
            mstore(add(terms, 0x1a0), PUB_2_Y_LO)
            s := calldataload(add(input, 0x40))
            mstore(add(terms, 0x1c0), s)
            success := and(success, lt(s, R))
            // Element 3: PUB_3
            mstore(add(terms, 0x1e0), PUB_3_X_HI)
            mstore(add(terms, 0x200), PUB_3_X_LO)
            mstore(add(terms, 0x220), PUB_3_Y_HI)
            mstore(add(terms, 0x240), PUB_3_Y_LO)
            s := calldataload(add(input, 0x60))
            mstore(add(terms, 0x260), s)
            success := and(success, lt(s, R))
            // Element 4: PUB_4
            mstore(add(terms, 0x280), PUB_4_X_HI)
            mstore(add(terms, 0x2a0), PUB_4_X_LO)
            mstore(add(terms, 0x2c0), PUB_4_Y_HI)
            mstore(add(terms, 0x2e0), PUB_4_Y_LO)
            s := calldataload(add(input, 0x80))
            mstore(add(terms, 0x300), s)
            success := and(success, lt(s, R))
            // Element 5: PUB_5
            mstore(add(terms, 0x320), PUB_5_X_HI)
            mstore(add(terms, 0x340), PUB_5_X_LO)
            mstore(add(terms, 0x360), PUB_5_Y_HI)
            mstore(add(terms, 0x380), PUB_5_Y_LO)
            s := calldataload(add(input, 0xa0))
            mstore(add(terms, 0x3a0), s)
            success := and(success, lt(s, R))
            // Element 6: PUB_6
            mstore(add(terms, 0x3c0), PUB_6_X_HI)
            mstore(add(terms, 0x3e0), PUB_6_X_LO)
            mstore(add(terms, 0x400), PUB_6_Y_HI)
            mstore(add(terms, 0x420), PUB_6_Y_LO)
            s := calldataload(add(input, 0xc0))
            mstore(add(terms, 0x440), s)
            success := and(success, lt(s, R))
            // Element 7: PUB_7
            mstore(add(terms, 0x460), PUB_7_X_HI)
            mstore(add(terms, 0x480), PUB_7_X_LO)
            mstore(add(terms, 0x4a0), PUB_7_Y_HI)
            mstore(add(terms, 0x4c0), PUB_7_Y_LO)
            s := calldataload(add(input, 0xe0))
            mstore(add(terms, 0x4e0), s)
            success := and(success, lt(s, R))
            // Element 8: PUB_8
            mstore(add(terms, 0x500), PUB_8_X_HI)
            mstore(add(terms, 0x520), PUB_8_X_LO)
            mstore(add(terms, 0x540), PUB_8_Y_HI)
            mstore(add(terms, 0x560), PUB_8_Y_LO)
            s := calldataload(add(input, 0x100))
            mstore(add(terms, 0x580), s)
            success := and(success, lt(s, R))
            // Element 9: PUB_9
            mstore(add(terms, 0x5a0), PUB_9_X_HI)
            mstore(add(terms, 0x5c0), PUB_9_X_LO)
            mstore(add(terms, 0x5e0), PUB_9_Y_HI)
            mstore(add(terms, 0x600), PUB_9_Y_LO)
            s := calldataload(add(input, 0x120))
            mstore(add(terms, 0x620), s)
            success := and(success, lt(s, R))
            // Element 10: PUB_10
            mstore(add(terms, 0x640), PUB_10_X_HI)
            mstore(add(terms, 0x660), PUB_10_X_LO)
            mstore(add(terms, 0x680), PUB_10_Y_HI)
            mstore(add(terms, 0x6a0), PUB_10_Y_LO)
            s := calldataload(add(input, 0x140))
            mstore(add(terms, 0x6c0), s)
            success := and(success, lt(s, R))
            // Element 11: PUB_11
            mstore(add(terms, 0x6e0), PUB_11_X_HI)
            mstore(add(terms, 0x700), PUB_11_X_LO)
            mstore(add(terms, 0x720), PUB_11_Y_HI)
            mstore(add(terms, 0x740), PUB_11_Y_LO)
            s := calldataload(add(input, 0x160))
            mstore(add(terms, 0x760), s)
            success := and(success, lt(s, R))
            // Element 12: PUB_12
            mstore(add(terms, 0x780), PUB_12_X_HI)
            mstore(add(terms, 0x7a0), PUB_12_X_LO)
            mstore(add(terms, 0x7c0), PUB_12_Y_HI)
            mstore(add(terms, 0x7e0), PUB_12_Y_LO)
            s := calldataload(add(input, 0x180))
            mstore(add(terms, 0x800), s)
            success := and(success, lt(s, R))
            // Element 13: PUB_13
            mstore(add(terms, 0x820), PUB_13_X_HI)
            mstore(add(terms, 0x840), PUB_13_X_LO)
            mstore(add(terms, 0x860), PUB_13_Y_HI)
            mstore(add(terms, 0x880), PUB_13_Y_LO)
            s := calldataload(add(input, 0x1a0))
            mstore(add(terms, 0x8a0), s)
            success := and(success, lt(s, R))
            // Element 14: PUB_14
            mstore(add(terms, 0x8c0), PUB_14_X_HI)
            mstore(add(terms, 0x8e0), PUB_14_X_LO)
            mstore(add(terms, 0x900), PUB_14_Y_HI)
            mstore(add(terms, 0x920), PUB_14_Y_LO)
            s := calldataload(add(input, 0x1c0))
            mstore(add(terms, 0x940), s)
            success := and(success, lt(s, R))
            // Element 15: PUB_15
            mstore(add(terms, 0x960), PUB_15_X_HI)
            mstore(add(terms, 0x980), PUB_15_X_LO)
            mstore(add(terms, 0x9a0), PUB_15_Y_HI)
            mstore(add(terms, 0x9c0), PUB_15_Y_LO)
            s := calldataload(add(input, 0x1e0))
            mstore(add(terms, 0x9e0), s)
            success := and(success, lt(s, R))
            // Element 16: PUB_16
            mstore(add(terms, 0xa00), PUB_16_X_HI)
            mstore(add(terms, 0xa20), PUB_16_X_LO)
            mstore(add(terms, 0xa40), PUB_16_Y_HI)
            mstore(add(terms, 0xa60), PUB_16_Y_LO)
            s := calldataload(add(input, 0x200))
            mstore(add(terms, 0xa80), s)
            success := and(success, lt(s, R))
            // Element 17: PUB_17
            mstore(add(terms, 0xaa0), PUB_17_X_HI)
            mstore(add(terms, 0xac0), PUB_17_X_LO)
            mstore(add(terms, 0xae0), PUB_17_Y_HI)
            mstore(add(terms, 0xb00), PUB_17_Y_LO)
            s := mload(publicCommitments)
            mstore(add(terms, 0xb20), s)
            success := and(success, lt(s, R))

            success := and(success, staticcall(gas(), PRECOMPILE_BLS12_G1MSM, terms, 0xb40, terms, 0x80))
            success := and(success, eq(returndatasize(), 0x80))
            success := and(success, staticcall(gas(), PRECOMPILE_BLS12_G1ADD, f, 0x100, f, 0x80))
            success := and(success, eq(returndatasize(), 0x80))
            // verifyProof has already subgroup-checked this commitment in the Pedersen pairing.
            mcopy(add(f, 0x80), commitments, 0x80)
            success := and(success, staticcall(gas(), PRECOMPILE_BLS12_G1ADD, f, 0x100, f, 0x80))
            success := and(success, eq(returndatasize(), 0x80))

            x_hi := mload(f)
            x_lo := mload(add(f, 0x20))
            y_hi := mload(add(f, 0x40))
            y_lo := mload(add(f, 0x60))
        }
        if (!success) {
            // Either Public input not in field, or verification key invalid.
            // We assume the contract is correctly generated, so the verification key is valid.
            revert PublicInputNotInField();
        }
    }

    /// Verify an uncompressed Groth16 proof.
    /// @notice Reverts with InvalidProof if the proof is invalid or
    /// with PublicInputNotInField the public input is not reduced.
    /// @notice There is no return value. If the function does not revert, the
    /// proof was successfully verified.
    /// @param proof the serialized proof, containing Ar (96 bytes G1), Bs (192 bytes G2),
    /// Krs (96 bytes G1) = 384 bytes total.
    /// Followed by commitments (1 × 96 bytes G1) and commitmentPok (96 bytes G1).
    /// @param input the public input field elements in the scalar field Fr.
    /// Elements must be reduced.
    function verifyProof(
        bytes calldata proof,
        uint256[17] calldata input
    ) public view {
        require(proof.length == 576, "invalid proof length");
        // Load commitment points and compute public commitment hashes
        uint256[1] memory publicCommitments;
        uint256[4] memory commitments;

        // Load commitment points from proof (padded to 128 bytes each in memory).
        // Translate canonical gnark infinity (0x40 || 0^95) to EIP-2537 all-zeros
        // and reject unflagged all-zeros, while leaving raw calldata untouched for hashing.
        bool commitmentValid = true;
        assembly ("memory-safe") {
            function decodeG1(dst, src) -> ok {
                let w0 := calldataload(src)
                let w1 := calldataload(add(src, 0x20))
                let w2 := calldataload(add(src, 0x40))
                let rest := or(w1, w2)
                ok := iszero(iszero(or(w0, rest)))
                if iszero(or(xor(w0, shl(248, 0x40)), rest)) {
                    w0 := 0
                }
                mstore(dst, shr(128, w0))
                mstore(add(dst, 0x20), or(shl(128, w0), shr(128, w1)))
                mstore(add(dst, 0x40), shr(128, shl(128, w1)))
                mstore(add(dst, 0x60), w2)
            }
            // Commitment 0: decode canonical 96-byte G1 from calldata into 128-byte EIP-2537 slot
            commitmentValid := and(commitmentValid, decodeG1(add(commitments, 0x0), add(proof.offset, 0x180)))
        }
        if (!commitmentValid) {
            revert CommitmentInvalid();
        }

        // Compute public commitment hashes
        uint256[] memory publicAndCommitmentCommitted;

        // Hash: keccak256(commitment_raw_bytes || publicAndCommitmentCommitted) % R
        // The commitment raw bytes are 96 bytes from calldata
        {
            bytes memory hashInput = abi.encodePacked(
                proof[384:480],
                publicAndCommitmentCommitted
            );
            publicCommitments[0] = uint256(keccak256(hashInput)) % R;
        }

        // Verify Pedersen commitments
        bool success;
        assembly ("memory-safe") {
            function decodeG1(dst, src) -> ok {
                let w0 := calldataload(src)
                let w1 := calldataload(add(src, 0x20))
                let w2 := calldataload(add(src, 0x40))
                let rest := or(w1, w2)
                ok := iszero(iszero(or(w0, rest)))
                if iszero(or(xor(w0, shl(248, 0x40)), rest)) {
                    w0 := 0
                }
                mstore(dst, shr(128, w0))
                mstore(add(dst, 0x20), or(shl(128, w0), shr(128, w1)))
                mstore(add(dst, 0x40), shr(128, shl(128, w1)))
                mstore(add(dst, 0x60), w2)
            }

            let f := mload(0x40)

            // Pair 0: e(commitment, GSigmaNeg)
            // Load commitment G1 point (already padded in commitments memory)
            mcopy(f, commitments, 0x80)
            // GSigmaNeg G2 point
            mstore(add(f, 0x80), PEDERSEN_GSIGMANEG_X_0_HI)
            mstore(add(f, 0xa0), PEDERSEN_GSIGMANEG_X_0_LO)
            mstore(add(f, 0xc0), PEDERSEN_GSIGMANEG_X_1_HI)
            mstore(add(f, 0xe0), PEDERSEN_GSIGMANEG_X_1_LO)
            mstore(add(f, 0x100), PEDERSEN_GSIGMANEG_Y_0_HI)
            mstore(add(f, 0x120), PEDERSEN_GSIGMANEG_Y_0_LO)
            mstore(add(f, 0x140), PEDERSEN_GSIGMANEG_Y_1_HI)
            mstore(add(f, 0x160), PEDERSEN_GSIGMANEG_Y_1_LO)

            // Pair 1: e(Pok, G)
            // Decode canonical 96-byte PoK from proof calldata (at offset after commitments)
            success := decodeG1(add(f, 0x180), add(proof.offset, 0x1e0))
            // G point
            mstore(add(f, 0x200), PEDERSEN_G_X_0_HI)
            mstore(add(f, 0x220), PEDERSEN_G_X_0_LO)
            mstore(add(f, 0x240), PEDERSEN_G_X_1_HI)
            mstore(add(f, 0x260), PEDERSEN_G_X_1_LO)
            mstore(add(f, 0x280), PEDERSEN_G_Y_0_HI)
            mstore(add(f, 0x2a0), PEDERSEN_G_Y_0_LO)
            mstore(add(f, 0x2c0), PEDERSEN_G_Y_1_HI)
            mstore(add(f, 0x2e0), PEDERSEN_G_Y_1_LO)

            // BLS12_PAIR: 2 pairs × 384 bytes = 768 bytes
            if success {
                success := staticcall(gas(), PRECOMPILE_BLS12_PAIR, f, 0x300, f, 0x20)
                success := and(success, and(eq(returndatasize(), 0x20), eq(mload(f), 1)))
            }
        }
        if (!success) {
            revert CommitmentInvalid();
        }

        (uint256 Lx_hi, uint256 Lx_lo, uint256 Ly_hi, uint256 Ly_lo) = publicInputMSM(
            input,
            publicCommitments,
            commitments
        );

        // Verify the Groth16 pairing equation:
        // e(A, B) · e(C, -δ) · e(α, -β) · e(L_pub, -γ) = 1
        //
        // Pairing input: 4 pairs × (G1[128] + G2[256]) = 4 × 384 = 1536 bytes
        assembly ("memory-safe") {
            function decodeG1(dst, src) -> ok {
                let w0 := calldataload(src)
                let w1 := calldataload(add(src, 0x20))
                let w2 := calldataload(add(src, 0x40))
                let rest := or(w1, w2)
                ok := iszero(iszero(or(w0, rest)))
                if iszero(or(xor(w0, shl(248, 0x40)), rest)) {
                    w0 := 0
                }
                mstore(dst, shr(128, w0))
                mstore(add(dst, 0x20), or(shl(128, w0), shr(128, w1)))
                mstore(add(dst, 0x40), shr(128, shl(128, w1)))
                mstore(add(dst, 0x60), w2)
            }
            function decodeG2(dst, src) -> ok {
                // gnark-crypto serializes G2 as (X.A1, X.A0, Y.A1, Y.A0);
                // EIP-2537 expects (X.A0, X.A1, Y.A0, Y.A1). Check canonical
                // infinity (0x40 || 0^191) and reject unflagged all-zeros before reordering.
                let w0 := calldataload(src)
                let w1 := calldataload(add(src, 0x20))
                let w2 := calldataload(add(src, 0x40))
                let w3 := calldataload(add(src, 0x60))
                let w4 := calldataload(add(src, 0x80))
                let w5 := calldataload(add(src, 0xa0))
                let rest := or(or(w1, w2), or(w3, or(w4, w5)))
                ok := iszero(iszero(or(w0, rest)))
                if iszero(or(xor(w0, shl(248, 0x40)), rest)) {
                    w0 := 0
                }
                // X.A0
                mstore(dst, shr(128, shl(128, w1)))
                mstore(add(dst, 0x20), w2)
                // X.A1
                mstore(add(dst, 0x40), shr(128, w0))
                mstore(add(dst, 0x60), or(shl(128, w0), shr(128, w1)))
                // Y.A0
                mstore(add(dst, 0x80), shr(128, shl(128, w4)))
                mstore(add(dst, 0xa0), w5)
                // Y.A1
                mstore(add(dst, 0xc0), shr(128, w3))
                mstore(add(dst, 0xe0), or(shl(128, w3), shr(128, w4)))
            }

            let f := mload(0x40)

            // Pair 0: e(A, B)
            // A (G1): 96 bytes at proof offset 0x00
            success := decodeG1(f, proof.offset)
            // B (G2): 192 bytes at proof offset 0x60
            success := and(success, decodeG2(add(f, 0x80), add(proof.offset, 0x60)))

            // Pair 1: e(C, -δ)
            // C (G1): 96 bytes at proof offset 0x120
            success := and(success, decodeG1(add(f, 0x180), add(proof.offset, 0x120)))
            // -δ (constant G2)
            mstore(add(f, 0x200), DELTA_NEG_X_0_HI)
            mstore(add(f, 0x220), DELTA_NEG_X_0_LO)
            mstore(add(f, 0x240), DELTA_NEG_X_1_HI)
            mstore(add(f, 0x260), DELTA_NEG_X_1_LO)
            mstore(add(f, 0x280), DELTA_NEG_Y_0_HI)
            mstore(add(f, 0x2a0), DELTA_NEG_Y_0_LO)
            mstore(add(f, 0x2c0), DELTA_NEG_Y_1_HI)
            mstore(add(f, 0x2e0), DELTA_NEG_Y_1_LO)

            // Pair 2: e(α, -β)
            mstore(add(f, 0x300), ALPHA_X_HI)
            mstore(add(f, 0x320), ALPHA_X_LO)
            mstore(add(f, 0x340), ALPHA_Y_HI)
            mstore(add(f, 0x360), ALPHA_Y_LO)
            mstore(add(f, 0x380), BETA_NEG_X_0_HI)
            mstore(add(f, 0x3a0), BETA_NEG_X_0_LO)
            mstore(add(f, 0x3c0), BETA_NEG_X_1_HI)
            mstore(add(f, 0x3e0), BETA_NEG_X_1_LO)
            mstore(add(f, 0x400), BETA_NEG_Y_0_HI)
            mstore(add(f, 0x420), BETA_NEG_Y_0_LO)
            mstore(add(f, 0x440), BETA_NEG_Y_1_HI)
            mstore(add(f, 0x460), BETA_NEG_Y_1_LO)

            // Pair 3: e(L_pub, -γ)
            mstore(add(f, 0x480), Lx_hi)
            mstore(add(f, 0x4a0), Lx_lo)
            mstore(add(f, 0x4c0), Ly_hi)
            mstore(add(f, 0x4e0), Ly_lo)
            mstore(add(f, 0x500), GAMMA_NEG_X_0_HI)
            mstore(add(f, 0x520), GAMMA_NEG_X_0_LO)
            mstore(add(f, 0x540), GAMMA_NEG_X_1_HI)
            mstore(add(f, 0x560), GAMMA_NEG_X_1_LO)
            mstore(add(f, 0x580), GAMMA_NEG_Y_0_HI)
            mstore(add(f, 0x5a0), GAMMA_NEG_Y_0_LO)
            mstore(add(f, 0x5c0), GAMMA_NEG_Y_1_HI)
            mstore(add(f, 0x5e0), GAMMA_NEG_Y_1_LO)

            // BLS12_PAIR: 4 pairs × 384 bytes = 1536 bytes
            if success {
                success := staticcall(gas(), PRECOMPILE_BLS12_PAIR, f, 0x600, f, 0x20)
                success := and(success, and(eq(returndatasize(), 0x20), eq(mload(f), 1)))
            }
        }
        if (!success) {
            // Either proof or verification key invalid.
            // We assume the contract is correctly generated, so the verification key is valid.
            revert ProofInvalid();
        }
    }
}
