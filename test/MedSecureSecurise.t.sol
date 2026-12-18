// SPDX-License-Identifier: MIT
pragma solidity 0.8.20;

import {Test, console2, Vm} from "forge-std/Test.sol";
import {MedSecureSecurise} from "../src/MedSecure_Securise.sol";
import {MedSecure_Attaquant} from "../src/MedSecure_Attaquant.sol";

/// @title  Étape 4 — Tests de résistance de MedSecure_Securise.sol
/// @notice Les MÊMES attaques (MedSecure_Attaquant) sont rejouées contre la version corrigée :
///         chacune doit être bloquée avec une erreur explicite, tandis que les parcours
///         légitimes continuent de fonctionner.
contract MedSecureSecuriseTest is Test {
    MedSecureSecurise internal ms;
    MedSecure_Attaquant internal att;

    address internal admin = makeAddr("admin");
    address internal medecin = makeAddr("drBenAli");
    address internal medecin2 = makeAddr("drNonAutorise");
    address internal labo = makeAddr("laboPasteur");
    address internal pharmacie = makeAddr("pharmacieCentrale");
    address internal assurance = makeAddr("assuranceX");
    address internal patient = makeAddr("patientAmira");
    address internal mallory = makeAddr("mallory");

    bytes internal constant CHIFFRE = hex"a1b2c3d4e5f60718293a4b5c6d7e8f90"; // contenu chiffré (AES-256-GCM) simulé
    string internal constant URI = "ipfs://bafybeigdyrresultatvihchiffre";

    // Événements redéclarés pour vm.expectEmit (Solidity 0.8.20)
    event DossierConsulte(address indexed patient, address indexed acteur, uint256 horodatage);
    event AdministrationTransferee(address indexed ancienAdministrateur, address indexed nouvelAdministrateur);

    // Raccourcis vers les types du contrat
    MedSecureSecurise.Role internal constant MEDECIN = MedSecureSecurise.Role.Medecin;

    // Empreintes SHA-256 pré-calculées : l'appel au précompilé sha256 consommerait vm.prank / vm.expectRevert
    bytes32 internal hChiffre;
    bytes32 internal hX;
    bytes32 internal hOrdo;
    bytes32 internal hAnalyse;

    function setUp() public {
        hChiffre = sha256(CHIFFRE);
        hX = sha256("x");
        hOrdo = sha256("ordo");
        hAnalyse = sha256("analyse");
        vm.warp(1_765_000_000);
        vm.prank(admin);
        ms = new MedSecureSecurise();

        vm.startPrank(admin);
        _enregistrerEtVerifier(medecin, "Dr Ben Ali", MedSecureSecurise.Role.Medecin);
        _enregistrerEtVerifier(medecin2, "Dr Non Autorise", MedSecureSecurise.Role.Medecin);
        _enregistrerEtVerifier(labo, "Laboratoire Pasteur", MedSecureSecurise.Role.Laboratoire);
        _enregistrerEtVerifier(pharmacie, "Pharmacie Centrale", MedSecureSecurise.Role.Pharmacie);
        _enregistrerEtVerifier(assurance, "Assurance X", MedSecureSecurise.Role.Assurance);
        vm.stopPrank();

        vm.startPrank(patient);
        ms.creerDossier("ipfs://bafyprofilamirachiffre");
        ms.accorderAcces(medecin);
        ms.accorderAcces(labo);
        ms.accorderAcces(assurance);
        vm.stopPrank();

        vm.prank(medecin);
        ms.ajouterDocument(patient, MedSecureSecurise.TypeDocument.Resultat, URI, hChiffre);

        vm.prank(mallory);
        att = new MedSecure_Attaquant(address(ms), true);
    }

    function _enregistrerEtVerifier(address compte, string memory nom, MedSecureSecurise.Role role) internal {
        ms.enregistrerActeur(compte, nom, role);
        ms.modifierVerification(compte, true);
    }

    function _bloquee(string memory faille, string memory erreur) internal pure {
        console2.log(string.concat("[", faille, "] ATTAQUE BLOQUEE -> revert "), erreur);
    }

    // =====================================================================
    //  RÉSISTANCE AUX ATTAQUES F1..F10 (même contrat d'attaque qu'à l'Étape 2)
    // =====================================================================

    function test_F1_UsurpationDeRoleBloquee() public {
        vm.expectRevert(abi.encodeWithSelector(MedSecureSecurise.NonAdministrateur.selector, address(att)));
        vm.prank(mallory);
        att.attaqueF1_UsurperRole("Dr Faux Medecin", uint8(MEDECIN));
        _bloquee("F1", "NonAdministrateur(attaquant)");
        (, MedSecureSecurise.Role role, bool verifie) = ms.acteurs(address(att));
        assertEq(uint8(role), 0);
        assertFalse(verifie);
    }

    function test_F1_EcrasementDActeurBloque() public {
        vm.expectRevert(abi.encodeWithSelector(MedSecureSecurise.NonAdministrateur.selector, address(att)));
        vm.prank(mallory);
        att.attaqueF1_EcraserActeur(medecin, "Compte radie", 0);
        // Même l'administrateur ne peut pas écraser une fiche existante
        vm.expectRevert(abi.encodeWithSelector(MedSecureSecurise.ActeurDejaEnregistre.selector, medecin));
        vm.prank(admin);
        ms.enregistrerActeur(medecin, "Autre", MedSecureSecurise.Role.Hopital);
        _bloquee("F1", "NonAdministrateur / ActeurDejaEnregistre");
    }

    function test_F1_NouvelActeurNonVerifieParDefaut() public {
        address nouveau = makeAddr("nouveauMedecin");
        vm.prank(admin);
        ms.enregistrerActeur(nouveau, "Dr Nouveau", MEDECIN);
        (,, bool verifie) = ms.acteurs(nouveau);
        assertFalse(verifie, "verification = etape distincte de l'enregistrement");
    }

    function test_F2_LectureNonAutoriseeBloquee() public {
        vm.expectRevert(abi.encodeWithSelector(MedSecureSecurise.AccesNonAutorise.selector, patient, address(att)));
        vm.prank(mallory);
        att.attaqueF2_LireDocuments(patient);
        _bloquee("F2", "AccesNonAutorise(patient, attaquant)");
    }

    function test_F2_GetterPublicDossiersSupprime() public {
        vm.expectRevert(); // la fonction dossiers(address) n'existe plus (mapping private)
        vm.prank(mallory);
        att.attaqueF2_LireMetadonnees(patient);
        _bloquee("F2", "(aucune fonction dossiers(address) - mapping private)");
    }

    function test_F2_MedecinVerifieMaisNonAutoriseNePeutPasLire() public {
        vm.expectRevert(abi.encodeWithSelector(MedSecureSecurise.AccesNonAutorise.selector, patient, medecin2));
        vm.prank(medecin2);
        ms.lireDocuments(patient);
    }

    function test_F2_AdministrateurNePeutPasLire() public {
        vm.expectRevert(abi.encodeWithSelector(MedSecureSecurise.AccesNonAutorise.selector, patient, admin));
        vm.prank(admin);
        ms.lireDocuments(patient);
    }

    function test_F2_MedecinSuspenduNePeutPlusLire() public {
        vm.prank(admin);
        ms.modifierVerification(medecin, false);
        vm.expectRevert(abi.encodeWithSelector(MedSecureSecurise.ActeurNonVerifie.selector, medecin));
        vm.prank(medecin);
        ms.lireDocuments(patient);
    }

    function testFuzz_NulNePeutLireUnDossierSansAutorisation(address intrus) public {
        vm.assume(intrus != patient && intrus != medecin && intrus != labo && intrus != assurance);
        vm.expectRevert(abi.encodeWithSelector(MedSecureSecurise.AccesNonAutorise.selector, patient, intrus));
        vm.prank(intrus);
        ms.lireDocuments(patient);
        vm.expectRevert(abi.encodeWithSelector(MedSecureSecurise.AccesNonAutorise.selector, patient, intrus));
        vm.prank(intrus);
        ms.consulterDossier(patient);
    }

    function test_F3_InjectionDeFauxDocumentBloquee() public {
        vm.expectRevert(abi.encodeWithSelector(MedSecureSecurise.ActeurNonEnregistre.selector, address(att)));
        vm.prank(mallory);
        att.attaqueF3_InjecterFauxDocument(patient, "Ordonnance", "ipfs://fausseordonnance");
        _bloquee("F3", "ActeurNonEnregistre(attaquant)");
        vm.prank(patient);
        assertEq(ms.lireDocuments(patient).length, 1);
    }

    function test_F3_SeulsActeursVerifiesEtAutorisesPeuventAjouter() public {
        bytes32 h = hX;
        // Vérifié mais non autorisé par le patient
        vm.expectRevert(abi.encodeWithSelector(MedSecureSecurise.AccesNonAutorise.selector, patient, medecin2));
        vm.prank(medecin2);
        ms.ajouterDocument(patient, MedSecureSecurise.TypeDocument.Ordonnance, "ipfs://x", h);
        // Autorisé mais suspendu (non vérifié)
        vm.prank(admin);
        ms.modifierVerification(labo, false);
        vm.expectRevert(abi.encodeWithSelector(MedSecureSecurise.ActeurNonVerifie.selector, labo));
        vm.prank(labo);
        ms.ajouterDocument(patient, MedSecureSecurise.TypeDocument.Resultat, "ipfs://x", h);
        // Autorisé et vérifié mais rôle non habilité à produire un document médical
        vm.expectRevert(
            abi.encodeWithSelector(MedSecureSecurise.RoleNonHabilite.selector, MedSecureSecurise.Role.Assurance)
        );
        vm.prank(assurance);
        ms.ajouterDocument(patient, MedSecureSecurise.TypeDocument.Rapport, "ipfs://x", h);
        // Le patient lui-même n'est pas un professionnel de santé
        vm.expectRevert(abi.encodeWithSelector(MedSecureSecurise.ActeurNonEnregistre.selector, patient));
        vm.prank(patient);
        ms.ajouterDocument(patient, MedSecureSecurise.TypeDocument.Rapport, "ipfs://x", h);
    }

    function test_F4_DocumentsNonSupprimablesApresDepot() public {
        vm.expectRevert(MedSecureSecurise.SuppressionInterdite.selector);
        vm.prank(mallory);
        att.attaqueF4_SupprimerDocument(patient, 0);
        _bloquee("F4", "SuppressionInterdite()");
        // Ni le patient, ni l'admin, ni l'auteur ne peuvent supprimer
        address[3] memory comptes = [patient, admin, medecin];
        for (uint256 i = 0; i < 3; i++) {
            vm.expectRevert(MedSecureSecurise.SuppressionInterdite.selector);
            vm.prank(comptes[i]);
            ms.supprimerDocument(patient, 0);
        }
        vm.prank(patient);
        MedSecureSecurise.Document[] memory docs = ms.lireDocuments(patient);
        assertEq(docs.length, 1);
        assertEq(docs[0].hashContenu, hChiffre, "document intact");
    }

    function test_F5_SuppressionDeDossierBloquee() public {
        vm.expectRevert(MedSecureSecurise.SuppressionInterdite.selector);
        vm.prank(mallory);
        att.attaqueF5_SupprimerDossier(patient);
        _bloquee("F5", "SuppressionInterdite()");
        vm.expectRevert(MedSecureSecurise.SuppressionInterdite.selector);
        vm.prank(admin);
        ms.supprimerDossier(patient);
        vm.prank(patient);
        assertEq(ms.lireDocuments(patient).length, 1);
    }

    function test_F6_ModificationDeVerificationBloquee() public {
        vm.expectRevert(abi.encodeWithSelector(MedSecureSecurise.NonAdministrateur.selector, address(att)));
        vm.prank(mallory);
        att.attaqueF6_ModifierVerification(medecin, false);
        _bloquee("F6", "NonAdministrateur(attaquant)");
        (,, bool verifie) = ms.acteurs(medecin);
        assertTrue(verifie);
    }

    function test_F7_PriseDAdministrationBloquee() public {
        vm.expectRevert(abi.encodeWithSelector(MedSecureSecurise.NonAdministrateur.selector, address(att)));
        vm.prank(mallory);
        att.attaqueF7_PrendreAdministration();
        vm.expectRevert(abi.encodeWithSelector(MedSecureSecurise.NonAdministrateur.selector, address(att)));
        vm.prank(mallory);
        att.attaqueF7_BruleAdministration();
        _bloquee("F7", "NonAdministrateur(attaquant)");
        assertEq(ms.administrateur(), admin);
    }

    function test_F7_TransfertAdministrationEnDeuxEtapes() public {
        address nouvelAdmin = makeAddr("nouvelAdmin");
        vm.expectRevert(MedSecureSecurise.AdresseNulle.selector);
        vm.prank(admin);
        ms.proposerAdministration(address(0));

        vm.prank(admin);
        ms.proposerAdministration(nouvelAdmin);
        assertEq(ms.administrateur(), admin, "rien ne change avant acceptation");

        vm.expectRevert(abi.encodeWithSelector(MedSecureSecurise.NonAdministrateurEnAttente.selector, mallory));
        vm.prank(mallory);
        ms.accepterAdministration();

        vm.expectEmit(true, true, false, false, address(ms));
        emit AdministrationTransferee(admin, nouvelAdmin);
        vm.prank(nouvelAdmin);
        ms.accepterAdministration();
        assertEq(ms.administrateur(), nouvelAdmin);
        assertEq(ms.administrateurEnAttente(), address(0));

        vm.expectRevert(abi.encodeWithSelector(MedSecureSecurise.NonAdministrateur.selector, admin));
        vm.prank(admin);
        ms.enregistrerActeur(makeAddr("x"), "X", MEDECIN);
        console2.log("[F7] Transfert en 2 etapes OK, nouvel administrateur :", ms.administrateur());
    }

    function test_F8_AucuneDonneeMedicaleEnClair() public {
        vm.prank(patient);
        MedSecureSecurise.Document[] memory docs = ms.lireDocuments(patient);
        console2.log("[F8] On-chain : uniquement la reference chiffree :", docs[0].uriChiffre);
        console2.log("[F8] + empreinte SHA-256 du contenu chiffre :");
        console2.logBytes32(docs[0].hashContenu);
        assertEq(docs[0].uriChiffre, URI);
        assertEq(docs[0].hashContenu, hChiffre);

        // Contrôle d'intégrité du fichier chiffré récupéré sur IPFS
        vm.startPrank(medecin);
        assertTrue(ms.verifierIntegrite(patient, 0, CHIFFRE), "contenu intact");
        assertFalse(ms.verifierIntegrite(patient, 0, hex"deadbeef"), "contenu altere detecte");
        vm.expectRevert(abi.encodeWithSelector(MedSecureSecurise.IndexInvalide.selector, 7));
        ms.verifierIntegrite(patient, 7, CHIFFRE);
        vm.stopPrank();
    }

    function test_F8_EvenementsSansDonneeSensible() public {
        vm.recordLogs();
        vm.prank(medecin);
        ms.ajouterDocument(patient, MedSecureSecurise.TypeDocument.Ordonnance, "ipfs://bafyordo", hOrdo);
        Vm.Log[] memory logs = vm.getRecordedLogs();
        (MedSecureSecurise.TypeDocument typeDoc, bytes32 h) =
            abi.decode(logs[0].data, (MedSecureSecurise.TypeDocument, bytes32));
        assertEq(uint8(typeDoc), uint8(MedSecureSecurise.TypeDocument.Ordonnance));
        assertEq(h, hOrdo);
        assertEq(logs[0].topics.length, 4, "patient, auteur et index indexes");
    }

    function test_F9_AutorisationsIncoherentesBloquees() public {
        vm.expectRevert(abi.encodeWithSelector(MedSecureSecurise.DossierInexistant.selector, address(att)));
        vm.prank(mallory);
        att.attaqueF9_AutorisationsIncoherentes(address(0xDEAD), 5);
        _bloquee("F9", "DossierInexistant(attaquant)");

        vm.startPrank(patient);
        vm.expectRevert(abi.encodeWithSelector(MedSecureSecurise.AccesDejaAccorde.selector, medecin));
        ms.accorderAcces(medecin);
        vm.expectRevert(abi.encodeWithSelector(MedSecureSecurise.ActeurNonEnregistre.selector, address(0xDEAD)));
        ms.accorderAcces(address(0xDEAD));
        vm.expectRevert(MedSecureSecurise.AdresseNulle.selector);
        ms.accorderAcces(address(0));
        vm.stopPrank();

        address nonVerifie = makeAddr("nonVerifie");
        vm.prank(admin);
        ms.enregistrerActeur(nonVerifie, "Radio Sud", MedSecureSecurise.Role.Radiologie);
        vm.expectRevert(abi.encodeWithSelector(MedSecureSecurise.ActeurNonVerifie.selector, nonVerifie));
        vm.prank(patient);
        ms.accorderAcces(nonVerifie);
    }

    function test_F9_RevocationRetireDeLaListeEtBloqueLAcces() public {
        vm.prank(patient);
        ms.retirerAcces(medecin);
        vm.prank(patient);
        address[] memory liste = ms.consulterAutorisations();
        assertEq(liste.length, 2);
        for (uint256 i = 0; i < liste.length; i++) {
            assertTrue(liste[i] != medecin);
        }
        vm.expectRevert(abi.encodeWithSelector(MedSecureSecurise.AccesNonAutorise.selector, patient, medecin));
        vm.prank(medecin);
        ms.lireDocuments(patient);
        vm.expectRevert(abi.encodeWithSelector(MedSecureSecurise.AccesNonAccorde.selector, medecin));
        vm.prank(patient);
        ms.retirerAcces(medecin);
        console2.log("[F9] Revocation : liste nettoyee, autorisations restantes :", liste.length);
    }

    function test_F9_DossierNonEcrasableEtPasDeDossierFantome() public {
        vm.expectRevert(abi.encodeWithSelector(MedSecureSecurise.DossierDejaExistant.selector, patient));
        vm.prank(patient);
        ms.creerDossier("ipfs://autre");
        address fantome = makeAddr("jamaisInscrit");
        vm.expectRevert(abi.encodeWithSelector(MedSecureSecurise.DossierInexistant.selector, fantome));
        vm.prank(medecin);
        ms.ajouterDocument(fantome, MedSecureSecurise.TypeDocument.Resultat, "ipfs://x", hX);
    }

    function test_F9_ConsultationSansTraceImpossible() public {
        vm.expectRevert(abi.encodeWithSelector(MedSecureSecurise.AccesNonAutorise.selector, patient, address(att)));
        att.attaqueF9_ConsultationSansTrace(patient);
    }

    function test_F9_ProfessionnelAutoriseNePeutPasLireSansTrace() public {
        vm.expectRevert(MedSecureSecurise.ConsultationNonJournalisee.selector);
        vm.prank(medecin);
        ms.lireDocuments(patient);
        vm.prank(medecin);
        assertEq(ms.consulterDossier(patient).length, 1);
        vm.prank(patient);
        assertEq(ms.consulterHistoriqueAcces().length, 1, "la consultation est tracee");
        console2.log("[F9] Lecture directe refusee au medecin -> ConsultationNonJournalisee ; consultation tracee");
    }

    function test_F9_HistoriqueDesAccesFonctionne() public {
        vm.warp(1_765_100_000);
        vm.expectEmit(true, true, false, true, address(ms));
        emit DossierConsulte(patient, medecin, 1_765_100_000);
        vm.prank(medecin);
        ms.consulterDossier(patient);

        vm.warp(1_765_200_000);
        vm.prank(labo);
        ms.consulterDossier(patient);

        vm.prank(patient);
        ms.consulterDossier(patient); // le patient consultant son propre dossier n'est pas journalisé

        vm.prank(patient);
        MedSecureSecurise.TraceAcces[] memory h = ms.consulterHistoriqueAcces();
        assertEq(h.length, 2);
        assertEq(h[0].acteur, medecin);
        assertEq(h[0].horodatage, 1_765_100_000);
        assertEq(uint8(h[0].role), uint8(MEDECIN));
        assertEq(h[1].acteur, labo);
        assertEq(h[1].horodatage, 1_765_200_000);
        for (uint256 i = 0; i < h.length; i++) {
            console2.log("[F9] Historique : acteur", h[i].acteur, "a consulte le dossier a", h[i].horodatage);
        }

        // Un tiers ne peut pas lire l'historique d'un patient (il n'agit que sur SON dossier)
        vm.expectRevert(abi.encodeWithSelector(MedSecureSecurise.DossierInexistant.selector, mallory));
        vm.prank(mallory);
        ms.consulterHistoriqueAcces();
    }

    function test_F10_ValidationDesEntrees() public {
        vm.expectRevert(abi.encodeWithSelector(MedSecureSecurise.NonAdministrateur.selector, address(att)));
        vm.prank(mallory);
        att.attaqueF10_EntreesInvalides();

        vm.startPrank(admin);
        vm.expectRevert(MedSecureSecurise.AdresseNulle.selector);
        ms.enregistrerActeur(address(0), "X", MEDECIN);
        vm.expectRevert(MedSecureSecurise.NomVide.selector);
        ms.enregistrerActeur(makeAddr("a"), "", MEDECIN);
        vm.expectRevert(abi.encodeWithSelector(MedSecureSecurise.RoleInvalide.selector, MedSecureSecurise.Role.Aucun));
        ms.enregistrerActeur(makeAddr("a"), "X", MedSecureSecurise.Role.Aucun);
        vm.expectRevert(abi.encodeWithSelector(MedSecureSecurise.RoleInvalide.selector, MedSecureSecurise.Role.Patient));
        ms.enregistrerActeur(makeAddr("a"), "X", MedSecureSecurise.Role.Patient);
        vm.expectRevert(abi.encodeWithSelector(MedSecureSecurise.ActeurNonEnregistre.selector, makeAddr("b")));
        ms.modifierVerification(makeAddr("b"), true);
        vm.stopPrank();

        vm.startPrank(medecin);
        vm.expectRevert(MedSecureSecurise.UriVide.selector);
        ms.ajouterDocument(patient, MedSecureSecurise.TypeDocument.Rapport, "", hX);
        vm.expectRevert(MedSecureSecurise.HashInvalide.selector);
        ms.ajouterDocument(patient, MedSecureSecurise.TypeDocument.Rapport, "ipfs://x", bytes32(0));
        vm.stopPrank();
    }

    // =====================================================================
    //  EXIGENCES DE L'ÉTAPE 4 ET PARCOURS LÉGITIMES
    // =====================================================================

    function test_SeulLePatientGereSesPropresAutorisations() public {
        // Un tiers n'a pas de prise sur le dossier d'Amira : il n'agit que sur le sien
        vm.expectRevert(abi.encodeWithSelector(MedSecureSecurise.DossierInexistant.selector, mallory));
        vm.prank(mallory);
        ms.accorderAcces(medecin2);
        vm.expectRevert(abi.encodeWithSelector(MedSecureSecurise.DossierInexistant.selector, medecin));
        vm.prank(medecin);
        ms.retirerAcces(medecin); // un professionnel ne peut pas modifier les autorisations du patient

        // Même avec son propre dossier, Mallory ne modifie que SES autorisations
        vm.startPrank(mallory);
        ms.creerDossier("ipfs://mallory");
        ms.accorderAcces(medecin2);
        vm.stopPrank();
        vm.expectRevert(abi.encodeWithSelector(MedSecureSecurise.AccesNonAutorise.selector, patient, medecin2));
        vm.prank(medecin2);
        ms.lireDocuments(patient);
        vm.prank(patient);
        assertEq(ms.consulterAutorisations().length, 3, "autorisations d'Amira inchangees");
    }

    function test_Legitime_ParcoursCompletFonctionne() public {
        vm.prank(patient);
        ms.accorderAcces(pharmacie);

        vm.prank(labo);
        ms.ajouterDocument(patient, MedSecureSecurise.TypeDocument.Resultat, "ipfs://bafyanalyse", hAnalyse);
        vm.prank(medecin);
        ms.ajouterDocument(patient, MedSecureSecurise.TypeDocument.Ordonnance, "ipfs://bafyordo", hOrdo);

        vm.prank(pharmacie);
        MedSecureSecurise.Document[] memory vuPharmacie = ms.consulterDossier(patient);
        assertEq(vuPharmacie.length, 3);
        assertEq(uint8(vuPharmacie[2].typeDocument), uint8(MedSecureSecurise.TypeDocument.Ordonnance));
        assertEq(vuPharmacie[2].auteur, medecin);
        assertEq(uint8(vuPharmacie[1].roleAuteur), uint8(MedSecureSecurise.Role.Laboratoire));

        vm.prank(assurance); // autorisée en lecture par le patient
        assertEq(ms.consulterDossier(patient).length, 3);

        vm.prank(patient);
        assertEq(ms.lireDocuments(patient).length, 3);
        vm.prank(patient);
        assertEq(ms.consulterHistoriqueAcces().length, 2);
        console2.log("[OK] Parcours legitime : 3 documents deposes et consultes par les acteurs autorises");
    }
}
